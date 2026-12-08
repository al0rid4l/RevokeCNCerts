using RevokeCNCerts.Adapters.Runtimes;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Jvm;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Adapters;

public sealed class JvmAdapterTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_JvmAdapterTests_" + Guid.NewGuid().ToString("N"));

	public JvmAdapterTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void JvmAdapterDistinguishesUserAndSystemScopeReimportsOnAllowlistAndReportsPartiallyProtected() {
		var fakeHome = Path.Combine(_tempRoot, "home", "alice");
		var sysRoot = Path.Combine(_tempRoot, "opt", "java");
		var userJdkCacerts = Path.Combine(fakeHome, ".sdkman", "candidates", "java", "21-tem", "lib", "security", "cacerts");
		var sysJdkCacerts = Path.Combine(sysRoot, "jdk-21", "lib", "security", "cacerts");
		Directory.CreateDirectory(Path.GetDirectoryName(userJdkCacerts)!);
		Directory.CreateDirectory(Path.GetDirectoryName(sysJdkCacerts)!);

		var root1 = EphemeralCertFactory.CreateRootCa("CN=CN Root 1, O=CFCA, C=CN");
		var root2 = EphemeralCertFactory.CreateRootCa("CN=CN Root 2, O=GDCA, C=CN");
		var cross = EphemeralCertFactory.CreateRootCa("CN=CN Cross Intermediate, O=CFCA, C=CN");
		var legit = EphemeralCertFactory.CreateRootCa("CN=Legit Root, O=ISRG, C=US");

		var jks = new JksKeyStore(trustedCerts: [
			new JksTrustedCertEntry("cfca-root", 1700000000000L, "X.509", root1.RawDer),
			new JksTrustedCertEntry("gdca-root", 1700000001000L, "X.509", root2.RawDer),
			new JksTrustedCertEntry("isrg-root", 1700000002000L, "X.509", legit.RawDer)
		]);
		var bytes = jks.Serialize();
		File.WriteAllBytes(userJdkCacerts, bytes);
		File.WriteAllBytes(sysJdkCacerts, bytes);

		var root1Loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("r1", "CFCA", "CFCA", root1, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(root1.Certificate));
		var root2Loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("r2", "GDCA", "GDCA", root2, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(root2.Certificate));
		var crossLoaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("c1", "Cross", "CFCA", cross, CertRegion.Cn, CertCategory.CrossSignedCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cross.Certificate));

		var desiredAll = new List<LoadedCertEntry> { root1Loaded, root2Loaded, crossLoaded };
		var bySha = desiredAll.ToDictionary(static x => x.Metadata.Sha256, StringComparer.OrdinalIgnoreCase);

		var engine = new JvmCacertsEngine(new DummyProcessRunner(), NoOpFileOwnershipRestorer.Instance);
		var adapter = new JvmAdapter(
			engine,
			searchRootsOverride: [Path.Combine(fakeHome, ".sdkman", "candidates", "java"), sysRoot],
			userHomeOverride: fakeHome);

		var userOnly = adapter.Detect(TargetScope.User);
		Assert.Single(userOnly);
		Assert.Equal(TargetScope.User, userOnly[0].Scope);

		var sysOnly = adapter.Detect(TargetScope.System);
		Assert.Single(sysOnly);
		Assert.Equal(TargetScope.System, sysOnly[0].Scope);

		var inst = userOnly[0];
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var baselineDir = Path.Combine(_tempRoot, "base");
		var owned = AdapterLedgerEntry.Empty(adapter.Id, inst.InstanceId, TargetScope.User);

		// 1. Before apply -> Drifted
		Assert.Equal(VerifyStatus.Drifted, adapter.Verify(inst, desiredAll).Status);

		// 2. Apply removes both root1 & root2, archives original DER bytes, leaves legit untouched.
		var plan1 = adapter.Plan(inst, desiredAll, owned);
		Assert.Equal(2, plan1.ToAddSha256.Count);
		Assert.Single(plan1.UnsupportedSha256);

		var apply1 = adapter.Apply(plan1, bySha, backup, baselineDir, owned);
		Assert.True(apply1.Succeeded);
		Assert.Equal(2, apply1.ArchivedCerts.Count);

		// 3. Verify honestly reports PartiallyProtected (because crossLoaded is unsupported by PositiveTrustOnly cacerts!)
		var verify1 = adapter.Verify(inst, desiredAll);
		Assert.Equal(VerifyStatus.PartiallyProtected, verify1.Status);
		Assert.Single(verify1.UnsupportedSha256);
		Assert.Equal(VerifyStatus.Protected, adapter.Verify(inst, [root1Loaded, root2Loaded]).Status);

		// 4. Allowlist reconciliation: remove root2 from desired -> Plan computes ToRemove=[root2], Apply RE-IMPORTS archived root2!
		var ownedAfter1 = new AdapterLedgerEntry(adapter.Id, inst.InstanceId, apply1.AddedSha256, apply1.ArchivedCerts, TargetScope.User);
		var desiredOnlyRoot1 = new List<LoadedCertEntry> { root1Loaded };
		var plan2 = adapter.Plan(inst, desiredOnlyRoot1, ownedAfter1);
		Assert.Equal([root2.Sha256], plan2.ToRemoveSha256);

		var apply2 = adapter.Apply(plan2, bySha, backup, baselineDir, ownedAfter1);
		Assert.True(apply2.Succeeded);
		Assert.Equal([root2.Sha256], apply2.RemovedSha256);

		var certsAfterReconcile = engine.ListTrustedCerts(userJdkCacerts);
		Assert.Equal(2, certsAfterReconcile.Count);
		Assert.Contains(certsAfterReconcile, c => c.Sha256 == root2.Sha256 && c.Alias == "gdca-root");
		Assert.Contains(certsAfterReconcile, c => c.Sha256 == legit.Sha256);
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed class DummyProcessRunner : IProcessRunner {
		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) => new(1, "", "");
	}
}
