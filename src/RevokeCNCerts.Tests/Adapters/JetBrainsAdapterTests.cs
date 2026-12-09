using RevokeCNCerts.Adapters.Apps;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Jvm;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Adapters;

public sealed class JetBrainsAdapterTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_JbTests_" + Guid.NewGuid().ToString("N"));

	public JetBrainsAdapterTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void JetBrainsAdapterDiscoversToolboxAndAndroidStudioJbrCacertsAppliesAndRestores() {
		var fakeHome = Path.Combine(_tempRoot, "home", "dev");
		var riderCacerts = Path.Combine(fakeHome, "AppData", "Local", "Programs", "Rider", "jbr", "lib", "security", "cacerts");
		var toolbox1Cacerts = Path.Combine(fakeHome, ".local", "share", "JetBrains", "Toolbox", "apps", "IDEA-U", "ch-0", "243.1", "jbr", "lib", "security", "cacerts");
		var androidStudioCacerts = Path.Combine(_tempRoot, "ProgramFiles", "Android", "Android Studio", "jbr", "lib", "security", "cacerts");

		Directory.CreateDirectory(Path.GetDirectoryName(riderCacerts)!);
		Directory.CreateDirectory(Path.GetDirectoryName(toolbox1Cacerts)!);
		Directory.CreateDirectory(Path.GetDirectoryName(androidStudioCacerts)!);

		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=JB Test CN Root, C=CN");
		var cross = EphemeralCertFactory.CreateRootCa("CN=JB Test CN Cross, C=CN");
		var legit = EphemeralCertFactory.CreateRootCa("CN=JB Test Legit Root, C=US");

		var jksBytes = new JksKeyStore(trustedCerts: [
			new JksTrustedCertEntry("cfca-root", 1700000000000L, "X.509", cnRoot.RawDer),
			new JksTrustedCertEntry("isrg-root", 1700000001000L, "X.509", legit.RawDer)
		]).Serialize();

		File.WriteAllBytes(riderCacerts, jksBytes);
		File.WriteAllBytes(toolbox1Cacerts, jksBytes);
		File.WriteAllBytes(androidStudioCacerts, jksBytes);

		var desired = new List<LoadedCertEntry> {
			new(EphemeralCertFactory.CreateEntry("r1", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
				X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate)),
			new(EphemeralCertFactory.CreateEntry("c1", "CN Cross", "CFCA", cross, CertRegion.Cn, CertCategory.CrossSignedCa, CertSeverity.High),
				X509CertificateHelper.FromX509Certificate2(cross.Certificate))
		};
		var bySha = desired.ToDictionary(static x => x.Metadata.Sha256, StringComparer.OrdinalIgnoreCase);

		var engine = new JvmCacertsEngine(new DummyProcessRunner(), NoOpFileOwnershipRestorer.Instance);
		var adapter = new JetBrainsAdapter(
			engine,
			[
				Path.Combine(fakeHome, "AppData", "Local", "Programs"),
				Path.Combine(fakeHome, ".local", "share", "JetBrains", "Toolbox", "apps"),
				Path.Combine(_tempRoot, "ProgramFiles", "Android")
			],
			fakeHome);

		var allInstances = adapter.Detect(TargetScope.All);
		Assert.Equal(3, allInstances.Count);
		Assert.Equal(2, adapter.Detect(TargetScope.User).Count);
		Assert.Single(adapter.Detect(TargetScope.System));

		var riderSuffix = Path.Combine("Rider", "jbr", "lib", "security", "cacerts");
		var riderInst = allInstances.Single(i => i.Location is not null && i.Location.EndsWith(riderSuffix, StringComparison.OrdinalIgnoreCase));
		var owned = AdapterLedgerEntry.Empty(adapter.Id, riderInst.InstanceId, TargetScope.User);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var baselineDir = Path.Combine(_tempRoot, "base-jb");

		var apply = adapter.Apply(adapter.Plan(riderInst, desired, owned), bySha, backup, baselineDir, owned);
		Assert.True(apply.Succeeded);
		Assert.Single(apply.ArchivedCerts);
		Assert.Equal(VerifyStatus.PartiallyProtected, adapter.Verify(riderInst, desired).Status);

		adapter.Restore(riderInst, new AdapterLedgerEntry(adapter.Id, riderInst.InstanceId, apply.AddedSha256, apply.ArchivedCerts, TargetScope.User), backup, baselineDir, false, false);
		Assert.Equal(2, engine.ListTrustedCerts(riderCacerts).Count);
		Assert.Equal(VerifyStatus.Drifted, adapter.Verify(riderInst, desired).Status);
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
