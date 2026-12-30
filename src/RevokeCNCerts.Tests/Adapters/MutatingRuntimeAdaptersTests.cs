using System.Security.Cryptography.X509Certificates;

using RevokeCNCerts.Adapters.Runtimes;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Engines.Darwin;
using RevokeCNCerts.Engines.EnvVars;
using RevokeCNCerts.Engines.Linux;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Engines.Windows;
using RevokeCNCerts.Tests.Engines;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Adapters;

public sealed class MutatingRuntimeAdaptersTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_RuntimeMutTests_" + Guid.NewGuid().ToString("N"));

	public MutatingRuntimeAdaptersTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void PythonAdapterBuildsFilteredBundleSetsEnvVarsVerifiesPartiallyProtectedAndRestores() {
		var (baseRootsPath, cnRoot, cross, _, desired, bySha) = CreateFixtureCatalog();
		var bundleCtx = new RuntimeBundleContext(
			Path.Combine(_tempRoot, "sys-ca-bundle.pem"),
			Path.Combine(_tempRoot, "usr-ca-bundle.pem")) {
			ActiveBaseRootsPemPath = baseRootsPath
		};

		var envStore = new InMemoryEnvironmentStore();
		var envEngine = new EnvVarEngine(envStore);
		var bundleEngine = new CaBundleEngine(NoOpFileOwnershipRestorer.Instance);
		var adapter = new PythonAdapter(envEngine, bundleEngine, bundleCtx, new FakeLocator("python3"));

		var inst = Assert.Single(adapter.Detect(TargetScope.User));
		var owned = AdapterLedgerEntry.Empty(adapter.Id, inst.InstanceId, TargetScope.User);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);

		Assert.Equal(VerifyStatus.Drifted, adapter.Verify(inst, desired).Status);

		var plan = adapter.Plan(inst, desired, owned);
		Assert.Single(plan.ToAddSha256);
		Assert.Single(plan.UnsupportedSha256);

		var apply = adapter.Apply(plan, bySha, backup, Path.Combine(_tempRoot, "base"), owned);
		Assert.True(apply.Succeeded);
		Assert.Equal(bundleCtx.UserBundlePath, envEngine.GetEffectiveValue("REQUESTS_CA_BUNDLE", TargetScope.User));
		Assert.Equal(bundleCtx.UserBundlePath, envEngine.GetEffectiveValue("PIP_CERT", TargetScope.User));
		Assert.True(File.Exists(bundleCtx.UserBundlePath));

		// PositiveTrustOnly with uncovered cross_signed_ca -> PartiallyProtected (exit 0)
		var verify = adapter.Verify(inst, desired);
		Assert.Equal(VerifyStatus.PartiallyProtected, verify.Status);
		Assert.Equal([cnRoot.Sha256], verify.CoveredSha256);
		Assert.Equal([cross.Sha256], verify.UnsupportedSha256);

		adapter.Restore(inst, new AdapterLedgerEntry(adapter.Id, inst.InstanceId, apply.AddedSha256, [], TargetScope.User), backup, Path.Combine(_tempRoot, "base"), false, false);
		Assert.Null(envEngine.GetEffectiveValue("REQUESTS_CA_BUNDLE", TargetScope.User));
		Assert.Null(envEngine.GetEffectiveValue("PIP_CERT", TargetScope.User));
		Assert.False(File.Exists(bundleCtx.UserBundlePath));
	}

	[Fact]
	public void NodeJsAdapterInjectsUseOpenSslCaPreservesUserFlagsAndFlagsAdditiveUseSystemCaAsDrifted() {
		var (baseRootsPath, _, _, _, desired, bySha) = CreateFixtureCatalog();
		var bundleCtx = new RuntimeBundleContext(
			Path.Combine(_tempRoot, "sys-ca.pem"),
			Path.Combine(_tempRoot, "usr-ca.pem")) {
			ActiveBaseRootsPemPath = baseRootsPath
		};

		var envStore = new InMemoryEnvironmentStore();
		envStore.SetValue("NODE_OPTIONS", "--max-old-space-size=4096 --use-system-ca", TargetScope.User);
		var envEngine = new EnvVarEngine(envStore);
		var bundleEngine = new CaBundleEngine(NoOpFileOwnershipRestorer.Instance);
		var adapter = new NodeJsAdapter(envEngine, bundleEngine, bundleCtx, new FakeLocator("node"));

		var inst = Assert.Single(adapter.Detect(TargetScope.User));
		// --use-system-ca alone is additive and must report Drifted with diagnostic note!
		var beforeVerify = adapter.Verify(inst, desired);
		Assert.Equal(VerifyStatus.Drifted, beforeVerify.Status);
		Assert.Contains("--use-system-ca", beforeVerify.Reason ?? "", StringComparison.Ordinal);

		var owned = AdapterLedgerEntry.Empty(adapter.Id, inst.InstanceId, TargetScope.User);
		var plan = adapter.Plan(inst, desired, owned);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var apply = adapter.Apply(plan, bySha, backup, Path.Combine(_tempRoot, "base-node"), owned);
		Assert.True(apply.Succeeded);

		var optsAfter = envEngine.GetEffectiveValue("NODE_OPTIONS", TargetScope.User);
		Assert.Contains("--max-old-space-size=4096", optsAfter ?? "", StringComparison.Ordinal);
		Assert.Contains("--use-openssl-ca", optsAfter ?? "", StringComparison.Ordinal);
		// C1: conflicting --use-system-ca MUST be removed so node.exe does not crash on startup!
		Assert.DoesNotContain("--use-system-ca", optsAfter ?? "", StringComparison.Ordinal);
		Assert.Equal(VerifyStatus.PartiallyProtected, adapter.Verify(inst, desired).Status);

		// C1: if conflicting flags somehow coexist, Verify must report Drifted (never PartiallyProtected!)
		envStore.SetValue("NODE_OPTIONS", "--use-system-ca --use-openssl-ca", TargetScope.User);
		var conflictVerify = adapter.Verify(inst, desired);
		Assert.Equal(VerifyStatus.Drifted, conflictVerify.Status);
		Assert.Contains("Conflicting", conflictVerify.Reason ?? "", StringComparison.Ordinal);

		// Restore puts back archived --use-system-ca and removes --use-openssl-ca while keeping --max-old-space-size=4096!
		envStore.SetValue("NODE_OPTIONS", optsAfter!, TargetScope.User);
		adapter.Restore(inst, new AdapterLedgerEntry(adapter.Id, inst.InstanceId, apply.AddedSha256, apply.ArchivedCerts, TargetScope.User), backup, Path.Combine(_tempRoot, "base-node"), false, false);
		var optsRestored = envEngine.GetEffectiveValue("NODE_OPTIONS", TargetScope.User);
		Assert.Contains("--max-old-space-size=4096", optsRestored ?? "", StringComparison.Ordinal);
		Assert.Contains("--use-system-ca", optsRestored ?? "", StringComparison.Ordinal);
		Assert.DoesNotContain("--use-openssl-ca", optsRestored ?? "", StringComparison.Ordinal);
		Assert.Null(envEngine.GetEffectiveValue("SSL_CERT_FILE", TargetScope.User));
	}

	[Fact]
	public void DenoAdapterRequiresBothEnvVarAndOsTrustStoreCoverage() {
		var (_, cnRoot, cross, _, desired, bySha) = CreateFixtureCatalog();
		var envStore = new InMemoryEnvironmentStore();
		var envEngine = new EnvVarEngine(envStore);

		var winStore = new WindowsStoreEngineTests.InMemoryWindowsCertificateStore();
		var winEngine = new WindowsStoreEngine(winStore, DisallowedOnlyCodeSigningPolicyProvider.Instance);
		var osChecker = new OsTrustInheritanceChecker(
			winEngine,
			new MacOsTrustEngine(new DummyProcessRunner()),
			new LinuxPkiEngine(new DummyProcessRunner(), NoOpFileOwnershipRestorer.Instance),
			platformOverride: "windows");

		var adapter = new DenoAdapter(envEngine, osChecker, new FakeLocator("deno"));
		var inst = Assert.Single(adapter.Detect(TargetScope.User));
		var owned = AdapterLedgerEntry.Empty(adapter.Id, inst.InstanceId, TargetScope.User);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);

		var apply = adapter.Apply(adapter.Plan(inst, desired, owned), bySha, backup, Path.Combine(_tempRoot, "base-deno"), owned);
		Assert.True(apply.Succeeded);
		Assert.Equal("system", envEngine.GetEffectiveValue("DENO_TLS_CA_STORE", TargetScope.User));

		// Even with DENO_TLS_CA_STORE=system, if OS Disallowed is empty -> Drifted (no false sense of security!)
		Assert.Equal(VerifyStatus.Drifted, adapter.Verify(inst, desired).Status);

		// Once OS Disallowed has both certs -> Protected!
		winStore.AddToDisallowed(StoreLocation.LocalMachine, cnRoot.RawDer);
		winStore.AddToDisallowed(StoreLocation.LocalMachine, cross.RawDer);
		Assert.Equal(VerifyStatus.Protected, adapter.Verify(inst, desired).Status);

		adapter.Restore(inst, new AdapterLedgerEntry(adapter.Id, inst.InstanceId, apply.AddedSha256, apply.ArchivedCerts, TargetScope.User), backup, Path.Combine(_tempRoot, "base-deno"), false, false);
		Assert.Null(envEngine.GetEffectiveValue("DENO_TLS_CA_STORE", TargetScope.User));
	}

	[Fact]
	public void DenoAdapterPreservesPreExistingSystemValueOnRestoreAndReconcilesRemovedEntries() {
		var (_, cnRoot, cross, _, desired, bySha) = CreateFixtureCatalog();
		var envStore = new InMemoryEnvironmentStore();
		envStore.SetValue("DENO_TLS_CA_STORE", "system", TargetScope.User);
		var envEngine = new EnvVarEngine(envStore);

		var winStore = new WindowsStoreEngineTests.InMemoryWindowsCertificateStore();
		var winEngine = new WindowsStoreEngine(winStore, DisallowedOnlyCodeSigningPolicyProvider.Instance);
		var osChecker = new OsTrustInheritanceChecker(
			winEngine,
			new MacOsTrustEngine(new DummyProcessRunner()),
			new LinuxPkiEngine(new DummyProcessRunner(), NoOpFileOwnershipRestorer.Instance),
			platformOverride: "windows");

		var adapter = new DenoAdapter(envEngine, osChecker, new FakeLocator("deno"));
		var inst = Assert.Single(adapter.Detect(TargetScope.User));
		var owned = AdapterLedgerEntry.Empty(adapter.Id, inst.InstanceId, TargetScope.User);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);

		// First apply when user already configured DENO_TLS_CA_STORE=system: records no ownership marker.
		var apply1 = adapter.Apply(adapter.Plan(inst, desired, owned), bySha, backup, Path.Combine(_tempRoot, "base-deno-pre"), owned);
		Assert.True(apply1.Succeeded);
		Assert.Empty(apply1.ArchivedCerts);

		// Subsequent reconciliation removing one cert must report it in RemovedSha256 so OwnedLedger stays accurate.
		var ledgerAfter1 = new AdapterLedgerEntry(adapter.Id, inst.InstanceId, [cnRoot.Sha256, cross.Sha256], apply1.ArchivedCerts, TargetScope.User);
		var reducedPlan = adapter.Plan(inst, [desired[0]], ledgerAfter1);
		Assert.Equal([cross.Sha256], reducedPlan.ToRemoveSha256);
		var apply2 = adapter.Apply(reducedPlan, bySha, backup, Path.Combine(_tempRoot, "base-deno-pre"), ledgerAfter1);
		Assert.True(apply2.Succeeded);
		Assert.Equal([cross.Sha256], apply2.RemovedSha256);

		// Restore must NOT delete pre-existing user DENO_TLS_CA_STORE=system!
		adapter.Restore(inst, ledgerAfter1, backup, Path.Combine(_tempRoot, "base-deno-pre"), false, false);
		Assert.Equal("system", envEngine.GetEffectiveValue("DENO_TLS_CA_STORE", TargetScope.User));
	}

	[Fact]
	public void NodeJsAdapterPreservesPreExistingUseOpenSslCaOnRestore() {
		var (baseRootsPath, _, _, _, desired, bySha) = CreateFixtureCatalog();
		var bundleCtx = new RuntimeBundleContext(
			Path.Combine(_tempRoot, "sys-pre-node.pem"),
			Path.Combine(_tempRoot, "usr-pre-node.pem")) {
			ActiveBaseRootsPemPath = baseRootsPath
		};

		var envStore = new InMemoryEnvironmentStore();
		envStore.SetValue("NODE_OPTIONS", "--max-old-space-size=4096 --use-openssl-ca", TargetScope.User);
		var envEngine = new EnvVarEngine(envStore);
		var bundleEngine = new CaBundleEngine(NoOpFileOwnershipRestorer.Instance);
		var adapter = new NodeJsAdapter(envEngine, bundleEngine, bundleCtx, new FakeLocator("node"));

		var inst = Assert.Single(adapter.Detect(TargetScope.User));
		var owned = AdapterLedgerEntry.Empty(adapter.Id, inst.InstanceId, TargetScope.User);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);

		var apply = adapter.Apply(adapter.Plan(inst, desired, owned), bySha, backup, Path.Combine(_tempRoot, "base-node-pre"), owned);
		Assert.True(apply.Succeeded);

		adapter.Restore(inst, new AdapterLedgerEntry(adapter.Id, inst.InstanceId, apply.AddedSha256, apply.ArchivedCerts, TargetScope.User), backup, Path.Combine(_tempRoot, "base-node-pre"), false, false);
		var optsAfterRestore = envEngine.GetEffectiveValue("NODE_OPTIONS", TargetScope.User);
		Assert.Contains("--max-old-space-size=4096", optsAfterRestore ?? "", StringComparison.Ordinal);
		Assert.Contains("--use-openssl-ca", optsAfterRestore ?? "", StringComparison.Ordinal);
		Assert.Null(envEngine.GetEffectiveValue("SSL_CERT_FILE", TargetScope.User));
	}

	[Fact]
	public void BunAdapterHonestlyReportsUnsupportedNeverProtected() {
		var (_, _, _, _, desired, _) = CreateFixtureCatalog();
		var bundleCtx = new RuntimeBundleContext(Path.Combine(_tempRoot, "s.pem"), Path.Combine(_tempRoot, "u.pem"));
		var adapter = new BunAdapter(bundleCtx, new FakeLocator("bun"));

		var inst = Assert.Single(adapter.Detect(TargetScope.All));
		var verify = adapter.Verify(inst, desired);
		Assert.Equal(VerifyStatus.Unsupported, verify.Status);
		Assert.Contains("--use-openssl-ca", verify.Reason ?? "", StringComparison.Ordinal);
	}

	private (string BaseRootsPath, GeneratedCert CnRoot, GeneratedCert Cross, GeneratedCert Legit, List<LoadedCertEntry> Desired, Dictionary<string, LoadedCertEntry> BySha) CreateFixtureCatalog() {
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root, O=CFCA, C=CN");
		var cross = EphemeralCertFactory.CreateRootCa("CN=CN Cross, O=CFCA, C=CN");
		var legit = EphemeralCertFactory.CreateRootCa("CN=Legit Root, O=ISRG, C=US");

		var baseRootsPath = Path.Combine(_tempRoot, "base-roots.pem");
		File.WriteAllText(baseRootsPath, cnRoot.Pem + legit.Pem);

		var cnLoaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate));
		var crossLoaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-cross", "CN Cross", "CFCA", cross, CertRegion.Cn, CertCategory.CrossSignedCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cross.Certificate));
		var desired = new List<LoadedCertEntry> { cnLoaded, crossLoaded };
		var bySha = desired.ToDictionary(static x => x.Metadata.Sha256, StringComparer.OrdinalIgnoreCase);
		return (baseRootsPath, cnRoot, cross, legit, desired, bySha);
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed class FakeLocator(params string[] available) : IRuntimeExecutableLocator {
		private readonly HashSet<string> _avail = new(available, StringComparer.OrdinalIgnoreCase);
		public string? FindExecutable(params string[] commandNames) =>
			commandNames.FirstOrDefault(n => _avail.Contains(n));
	}

	private sealed class InMemoryEnvironmentStore : IEnvironmentStore {
		private readonly Dictionary<(TargetScope Scope, string Name), string> _vars = [];
		public string? GetValue(string name, TargetScope scope) => _vars.TryGetValue((scope, name), out var v) ? v : null;
		public void SetValue(string name, string value, TargetScope scope) => _vars[(scope, name)] = value;
		public void RemoveValue(string name, TargetScope scope) => _vars.Remove((scope, name));
	}

	private sealed class DummyProcessRunner : IProcessRunner {
		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) => new(0, "", "");
	}
}
