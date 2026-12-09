using RevokeCNCerts.Adapters;
using RevokeCNCerts.Adapters.Apps;
using RevokeCNCerts.Adapters.Browsers;
using RevokeCNCerts.Adapters.Runtimes;
using RevokeCNCerts.Cli.Commands;
using RevokeCNCerts.Cli.Composition;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Engines.Darwin;
using RevokeCNCerts.Engines.EnvVars;
using RevokeCNCerts.Engines.Jvm;
using RevokeCNCerts.Engines.Linux;
using RevokeCNCerts.Engines.Nss;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Engines.Schedule;
using RevokeCNCerts.Engines.Windows;
using RevokeCNCerts.Tests.Engines;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Cli;

public sealed class Phase2CliIntegrationTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_P2CliTests_" + Guid.NewGuid().ToString("N"));

	public Phase2CliIntegrationTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void AdapterRegistryIncludesAllPhase1AndPhase2AdaptersStatically() {
		var winEngine = new WindowsStoreEngine(new WindowsStoreEngineTests.InMemoryWindowsCertificateStore(), DisallowedOnlyCodeSigningPolicyProvider.Instance);
		var macEngine = new MacOsTrustEngine(new DummyProcessRunner());
		var linuxEngine = new LinuxPkiEngine(new DummyProcessRunner(), NoOpFileOwnershipRestorer.Instance);
		var nssEngine = new NssEngine(DefaultNssProfileLockChecker.Instance, NoOpFileOwnershipRestorer.Instance);
		var jvmEngine = new JvmCacertsEngine(new DummyProcessRunner(), NoOpFileOwnershipRestorer.Instance);
		var envEngine = new EnvVarEngine(new DummyEnvStore());
		var caBundleEngine = new CaBundleEngine(NoOpFileOwnershipRestorer.Instance);
		var bundleCtx = new RuntimeBundleContext("/sys/ca.pem", "/usr/ca.pem");
		var policyOptions = new BrowserPolicyRuntimeOptions();

		var all = AdapterRegistry.CreateAll(
			winEngine,
			windowsChromiumPolicyStore: null,
			macEngine,
			linuxEngine,
			nssEngine,
			jvmEngine,
			envEngine,
			caBundleEngine,
			bundleCtx,
			DefaultRuntimeExecutableLocator.Instance,
			new DummyProcessRunner(),
			NoOpFileOwnershipRestorer.Instance,
			policyOptions);

		var ids = all.Select(static a => a.Id).ToHashSet(StringComparer.Ordinal);
		Assert.Contains("os-windows", ids);
		Assert.Contains("os-macos", ids);
		Assert.Contains("os-linux", ids);
		Assert.Contains("os-nixos", ids);
		Assert.Contains(FirefoxAdapter.AdapterId, ids);
		Assert.Contains(ChromiumAdapter.AdapterId, ids);
		Assert.Contains(SafariAdapter.AdapterId, ids);
		Assert.Contains(LinuxUserNssAdapter.AdapterId, ids);
		Assert.Contains(JvmAdapter.AdapterId, ids);
		Assert.Contains(PythonAdapter.AdapterId, ids);
		Assert.Contains(NodeJsAdapter.AdapterId, ids);
		Assert.Contains(DenoAdapter.AdapterId, ids);
		Assert.Contains(BunAdapter.AdapterId, ids);
		Assert.Contains(OsInheritedRuntimeAdapter.DotNetId, ids);
		Assert.Contains(OsInheritedRuntimeAdapter.GoId, ids);
		Assert.Contains(OsInheritedRuntimeAdapter.HaskellId, ids);
		Assert.Contains(OsInheritedRuntimeAdapter.ZigId, ids);
		Assert.Contains(OsInheritedRuntimeAdapter.RustNativeId, ids);
		Assert.Contains(OsInheritedRuntimeAdapter.CppNativeId, ids);
		Assert.Contains(ThunderbirdAdapter.AdapterId, ids);
		Assert.Contains(GitAdapter.AdapterId, ids);
		Assert.Contains(Msys2Adapter.AdapterId, ids);
		Assert.Contains(ContainerHostAdapter.DockerHostId, ids);
		Assert.Contains(ContainerHostAdapter.FlatpakHostId, ids);
		Assert.Contains(JetBrainsAdapter.AdapterId, ids);
	}

	[Fact]
	public void UserConfigDefaultHasForceBrowserPolicyFalse() {
		Assert.False(UserConfig.Default.ForceBrowserPolicy);
	}

	[Fact]
	public async Task SyncAndRestoreHonorPersistedForceBrowserPolicySetting() {
		var root1 = EphemeralCertFactory.CreateRootCa("CN=Phase2 Sync Root 1, C=CN");
		var root2 = EphemeralCertFactory.CreateRootCa("CN=Phase2 Sync Root 2, C=CN");
		var catV1 = EphemeralCertFactory.WriteValidCatalogDirectory(
			Path.Combine(_tempRoot, "cat-v1"),
			serial: 1,
			[(EphemeralCertFactory.CreateEntry("r1", "Root 1", "CFCA", root1, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High), root1)],
			[root1]);
		var catV2 = EphemeralCertFactory.WriteValidCatalogDirectory(
			Path.Combine(_tempRoot, "cat-v2"),
			serial: 2,
			[
				(EphemeralCertFactory.CreateEntry("r1", "Root 1", "CFCA", root1, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High), root1),
				(EphemeralCertFactory.CreateEntry("r2", "Root 2", "CFCA", root2, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High), root2)
			],
			[root1, root2]);

		var policyStore = new InMemoryWindowsChromiumPolicyStore();
		var policyOptions = new BrowserPolicyRuntimeOptions();
		var winEngine = new WindowsStoreEngine(new WindowsStoreEngineTests.InMemoryWindowsCertificateStore(), DisallowedOnlyCodeSigningPolicyProvider.Instance);
		var chromium = new ChromiumAdapter(
			winEngine,
			policyStore,
			new MacOsTrustEngine(new DummyProcessRunner()),
			platformOverride: "windows",
			runtimeOptions: policyOptions);

		var sysPaths = BuildPaths(Path.Combine(_tempRoot, "sys"));
		var usrPaths = BuildPaths(Path.Combine(_tempRoot, "usr"));
		var priv = new AlwaysElevatedChecker();
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var orchestrator = new RevocationOrchestrator([chromium], priv, backup, platformKeyOverride: "windows");
		var services = new AppServices(
			orchestrator,
			new ConfigStore(NoOpFileOwnershipRestorer.Instance),
			new StateLedgerStore(NoOpFileOwnershipRestorer.Instance),
			new CaBundleEngine(NoOpFileOwnershipRestorer.Instance),
			new DummyScheduleEngine(),
			priv,
			static (_, _) => throw new NotSupportedException(),
			sysPaths,
			usrPaths,
			Path.Combine(_tempRoot, "bin-cat"),
			"windows",
			NoOpFileOwnershipRestorer.Instance,
			policyOptions);

		var stdOut = new StringWriter();
		var stdErr = new StringWriter();
		var runner = new CommandRunner(services, stdOut, stdErr, isNonInteractive: true);

		// 1. Apply with --force-browser-policy persists force_browser_policy: true in system config.json.
		var applyExit = runner.RunApply(new ApplyCommandOptions {
			CatalogPath = catV1,
			Scope = TargetScope.System,
			ForceBrowserPolicy = true,
			Yes = true
		});
		Assert.Equal(ExitCodes.Ok, applyExit);
		Assert.True(ConfigStore.LoadOrDefault(sysPaths.ConfigFile).ForceBrowserPolicy);
		Assert.Contains(root1.Base64Der, policyStore.ReadDistrustedBase64Der(@"SOFTWARE\Policies\Google\Chrome"));

		// 2. Simulate fresh process where runtime options start false; sync MUST load force_browser_policy=true and add root2!
		policyOptions.ForceBrowserPolicy = false;
		var syncExit = await runner.RunSyncAsync(new SyncCommandOptions {
			CatalogPath = catV2,
			Scope = TargetScope.System,
			Quiet = true
		}, TestContext.Current.CancellationToken).ConfigureAwait(true);
		Assert.Equal(ExitCodes.Ok, syncExit);
		Assert.Contains(root2.Base64Der, policyStore.ReadDistrustedBase64Der(@"SOFTWARE\Policies\Google\Chrome"));
		Assert.Contains(root2.Base64Der, policyStore.ReadDistrustedBase64Der(@"SOFTWARE\Policies\Microsoft\Edge"));

		// 3. Simulate fresh process where runtime options start false; restore MUST clear forced policies cleanly!
		policyOptions.ForceBrowserPolicy = false;
		var restoreExit = runner.RunRestore(new RestoreCommandOptions { Scope = TargetScope.System });
		Assert.Equal(ExitCodes.Ok, restoreExit);
		Assert.Empty(policyStore.ReadDistrustedBase64Der(@"SOFTWARE\Policies\Google\Chrome"));
		Assert.Empty(policyStore.ReadDistrustedBase64Der(@"SOFTWARE\Policies\Microsoft\Edge"));
	}

	private static ScopedPaths BuildPaths(string root) =>
		new(
			ConfigFile: Path.Combine(root, "config.json"),
			DataDir: root,
			StateFile: Path.Combine(root, "state.json"),
			BaselineDir: Path.Combine(root, "baseline"),
			CatalogDir: Path.Combine(root, "catalog"),
			ManagedBundleFile: Path.Combine(root, "ca-bundle.pem"));

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed class AlwaysElevatedChecker : IPrivilegeChecker {
		public bool IsElevated() => true;
	}

	private sealed class DummyProcessRunner : IProcessRunner {
		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) => new(0, "", "");
	}

	private sealed class DummyEnvStore : IEnvironmentStore {
		public string? GetValue(string name, TargetScope scope) => null;
		public void SetValue(string name, string value, TargetScope scope) { }
		public void RemoveValue(string name, TargetScope scope) { }
	}

	private sealed class DummyScheduleEngine : IScheduleEngine {
		public ScheduleStatus Install(string executablePath, TargetScope scope) => new(true, "dummy", "ok");
		public ScheduleStatus Remove(TargetScope scope) => new(false, "dummy", "removed");
		public ScheduleStatus GetStatus(TargetScope scope) => new(false, "dummy", "none");
	}

	private sealed class InMemoryWindowsChromiumPolicyStore : IWindowsChromiumPolicyStore {
		private readonly Dictionary<string, List<string>> _store = new(StringComparer.OrdinalIgnoreCase);

		public IReadOnlyList<string> ReadDistrustedBase64Der(string registrySubKey) =>
			_store.TryGetValue(registrySubKey, out var list) ? list : [];

		public void WriteDistrustedBase64Der(string registrySubKey, IReadOnlyList<string> base64DerList) =>
			_store[registrySubKey] = [.. base64DerList];

		public void ClearDistrustedPolicy(string registrySubKey) =>
			_store.Remove(registrySubKey);
	}
}
