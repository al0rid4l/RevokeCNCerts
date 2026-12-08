using RevokeCNCerts.Adapters.Runtimes;
using RevokeCNCerts.Cli.Commands;
using RevokeCNCerts.Cli.Composition;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Engines.EnvVars;
using RevokeCNCerts.Engines.Jvm;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Engines.Schedule;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Cli;

public sealed class Phase3CliIntegrationTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_P3CliTests_" + Guid.NewGuid().ToString("N"));

	public Phase3CliIntegrationTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void CliApplyVerifyAndRestoreEndToEndAcrossJvmPythonAndNodeJsRuntimes() {
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=Phase3 CN Root, O=CFCA, C=CN");
		var legitRoot = EphemeralCertFactory.CreateRootCa("CN=Phase3 Legit Root, O=ISRG, C=US");
		var catalogDir = EphemeralCertFactory.WriteValidCatalogDirectory(
			Path.Combine(_tempRoot, "catalog"),
			serial: 10,
			[(EphemeralCertFactory.CreateEntry("p3-cn", "Phase3 CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High), cnRoot)],
			[cnRoot, legitRoot]);

		var fakeHome = Path.Combine(_tempRoot, "home", "dev");
		var jdkCacerts = Path.Combine(fakeHome, ".jdks", "jdk-21", "lib", "security", "cacerts");
		Directory.CreateDirectory(Path.GetDirectoryName(jdkCacerts)!);
		var initialJks = new JksKeyStore(trustedCerts: [
			new JksTrustedCertEntry("cfca-root", 1700000000000L, "X.509", cnRoot.RawDer),
			new JksTrustedCertEntry("isrg-root", 1700000001000L, "X.509", legitRoot.RawDer)
		]);
		File.WriteAllBytes(jdkCacerts, initialJks.Serialize());

		var sysPaths = BuildPaths(Path.Combine(_tempRoot, "sys"));
		var usrPaths = BuildPaths(Path.Combine(_tempRoot, "usr"));
		var bundleCtx = new RuntimeBundleContext(sysPaths.ManagedBundleFile, usrPaths.ManagedBundleFile);
		var envStore = new InMemoryEnvironmentStore();
		var envEngine = new EnvVarEngine(envStore);
		var bundleEngine = new CaBundleEngine(NoOpFileOwnershipRestorer.Instance);
		var jvmEngine = new JvmCacertsEngine(new DummyProcessRunner(), NoOpFileOwnershipRestorer.Instance);
		var locator = new FakeLocator("python3", "node");

		var jvmAdapter = new JvmAdapter(jvmEngine, [Path.Combine(fakeHome, ".jdks")], fakeHome);
		var pythonAdapter = new PythonAdapter(envEngine, bundleEngine, bundleCtx, locator);
		var nodeAdapter = new NodeJsAdapter(envEngine, bundleEngine, bundleCtx, locator);

		var priv = new UserOnlyPrivilegeChecker();
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var orchestrator = new RevocationOrchestrator([jvmAdapter, pythonAdapter, nodeAdapter], priv, backup, platformKeyOverride: "windows");
		var services = new AppServices(
			orchestrator,
			new ConfigStore(NoOpFileOwnershipRestorer.Instance),
			new StateLedgerStore(NoOpFileOwnershipRestorer.Instance),
			bundleEngine,
			new DummyScheduleEngine(),
			priv,
			static (_, _) => throw new NotSupportedException(),
			sysPaths,
			usrPaths,
			Path.Combine(_tempRoot, "bin-cat"),
			"windows",
			NoOpFileOwnershipRestorer.Instance,
			RuntimeBundleContext: bundleCtx);

		var stdOut = new StringWriter();
		var stdErr = new StringWriter();
		var runner = new CommandRunner(services, stdOut, stdErr, isNonInteractive: true);

		// 1. Before apply -> verify returns Drifted (2)
		Assert.Equal(ExitCodes.Drifted, runner.RunVerify(new VerifyCommandOptions { CatalogPath = catalogDir }));

		// 2. Apply user scope -> updates JVM cacerts, builds managed ca-bundle.pem on demand, sets Python & Node env vars!
		var applyExit = runner.RunApply(new ApplyCommandOptions { CatalogPath = catalogDir, Scope = TargetScope.User, Yes = true });
		Assert.Equal(ExitCodes.Ok, applyExit);
		Assert.Single(jvmEngine.ListTrustedCerts(jdkCacerts));
		Assert.True(File.Exists(usrPaths.ManagedBundleFile));
		Assert.Equal(usrPaths.ManagedBundleFile, envEngine.GetEffectiveValue("REQUESTS_CA_BUNDLE", TargetScope.User));
		Assert.Equal(usrPaths.ManagedBundleFile, envEngine.GetEffectiveValue("SSL_CERT_FILE", TargetScope.User));
		Assert.True(EnvVarEngine.ContainsToken(envEngine.GetEffectiveValue("NODE_OPTIONS", TargetScope.User), "--use-openssl-ca"));

		// 3. Verify now returns Ok (0)!
		Assert.Equal(ExitCodes.Ok, runner.RunVerify(new VerifyCommandOptions { CatalogPath = catalogDir }));

		// 4. Restore re-imports archived CN root into JVM cacerts and removes env vars + managed ca-bundle.pem!
		var restoreExit = runner.RunRestore(new RestoreCommandOptions { Scope = TargetScope.User });
		Assert.Equal(ExitCodes.Ok, restoreExit);
		Assert.Equal(2, jvmEngine.ListTrustedCerts(jdkCacerts).Count);
		Assert.Null(envEngine.GetEffectiveValue("REQUESTS_CA_BUNDLE", TargetScope.User));
		Assert.Null(envEngine.GetEffectiveValue("SSL_CERT_FILE", TargetScope.User));
		Assert.Null(envEngine.GetEffectiveValue("NODE_OPTIONS", TargetScope.User));
		Assert.False(File.Exists(usrPaths.ManagedBundleFile));
	}

	[Fact]
	public void ElevatedApplyAllThenRestoreAllRestoresBothSystemAndUserScopeTargetsFromSystemLedger() {
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=Elevated CN Root, O=CFCA, C=CN");
		var legitRoot = EphemeralCertFactory.CreateRootCa("CN=Elevated Legit Root, O=ISRG, C=US");
		var catalogDir = EphemeralCertFactory.WriteValidCatalogDirectory(
			Path.Combine(_tempRoot, "cat-elev"),
			serial: 11,
			[(EphemeralCertFactory.CreateEntry("e-cn", "Elevated CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High), cnRoot)],
			[cnRoot, legitRoot]);

		var fakeHome = Path.Combine(_tempRoot, "home", "adminuser");
		var userJdkCacerts = Path.Combine(fakeHome, ".jdks", "jdk-21", "lib", "security", "cacerts");
		Directory.CreateDirectory(Path.GetDirectoryName(userJdkCacerts)!);
		File.WriteAllBytes(
			userJdkCacerts,
			new JksKeyStore(trustedCerts: [
				new JksTrustedCertEntry("cfca-root", 1700000000000L, "X.509", cnRoot.RawDer),
				new JksTrustedCertEntry("isrg-root", 1700000001000L, "X.509", legitRoot.RawDer)
			]).Serialize());

		var sysPaths = BuildPaths(Path.Combine(_tempRoot, "elev-sys"));
		var usrPaths = BuildPaths(Path.Combine(_tempRoot, "elev-usr"));
		var bundleCtx = new RuntimeBundleContext(sysPaths.ManagedBundleFile, usrPaths.ManagedBundleFile);
		var envStore = new InMemoryEnvironmentStore();
		var envEngine = new EnvVarEngine(envStore);
		var bundleEngine = new CaBundleEngine(NoOpFileOwnershipRestorer.Instance);
		var jvmEngine = new JvmCacertsEngine(new DummyProcessRunner(), NoOpFileOwnershipRestorer.Instance);
		var jvmAdapter = new JvmAdapter(jvmEngine, [Path.Combine(fakeHome, ".jdks")], fakeHome);
		var pythonAdapter = new PythonAdapter(envEngine, bundleEngine, bundleCtx, new FakeLocator("python3"));

		var priv = new AlwaysElevatedChecker();
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var orchestrator = new RevocationOrchestrator([jvmAdapter, pythonAdapter], priv, backup, platformKeyOverride: "windows");
		var services = new AppServices(
			orchestrator,
			new ConfigStore(NoOpFileOwnershipRestorer.Instance),
			new StateLedgerStore(NoOpFileOwnershipRestorer.Instance),
			bundleEngine,
			new DummyScheduleEngine(),
			priv,
			static (_, _) => throw new NotSupportedException(),
			sysPaths,
			usrPaths,
			Path.Combine(_tempRoot, "bin-cat2"),
			"windows",
			NoOpFileOwnershipRestorer.Instance,
			RuntimeBundleContext: bundleCtx);

		var runner = new CommandRunner(services, new StringWriter(), new StringWriter(), isNonInteractive: true);

		// Elevated apply (default scope = All) stores BOTH User-scope JDK and System-scope Python into SystemPaths.StateFile!
		Assert.Equal(ExitCodes.Ok, runner.RunApply(new ApplyCommandOptions { CatalogPath = catalogDir, Yes = true }));
		Assert.Single(jvmEngine.ListTrustedCerts(userJdkCacerts));
		Assert.Equal(sysPaths.ManagedBundleFile, envEngine.GetEffectiveValue("REQUESTS_CA_BUNDLE", TargetScope.System));

		// Elevated restore (default scope = All) MUST restore BOTH System-scope Python AND User-scope JDK from SystemPaths.StateFile!
		Assert.Equal(ExitCodes.Ok, runner.RunRestore(new RestoreCommandOptions()));
		Assert.Equal(2, jvmEngine.ListTrustedCerts(userJdkCacerts).Count);
		Assert.Null(envEngine.GetEffectiveValue("REQUESTS_CA_BUNDLE", TargetScope.System));
	}

	private sealed class AlwaysElevatedChecker : IPrivilegeChecker {
		public bool IsElevated() => true;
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

	private sealed class UserOnlyPrivilegeChecker : IPrivilegeChecker {
		public bool IsElevated() => false;
	}

	private sealed class DummyProcessRunner : IProcessRunner {
		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) => new(1, "", "");
	}

	private sealed class DummyScheduleEngine : IScheduleEngine {
		public ScheduleStatus Install(string executablePath, TargetScope scope) => new(true, "dummy", "ok");
		public ScheduleStatus Remove(TargetScope scope) => new(false, "dummy", "removed");
		public ScheduleStatus GetStatus(TargetScope scope) => new(false, "dummy", "none");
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
}
