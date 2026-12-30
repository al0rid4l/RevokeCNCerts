using System.Security.Cryptography;
using System.Text;

using Microsoft.Data.Sqlite;

using RevokeCNCerts.Adapters.Apps;
using RevokeCNCerts.Adapters.Browsers;
using RevokeCNCerts.Adapters.Os;
using RevokeCNCerts.Adapters.Runtimes;
using RevokeCNCerts.Cli.Commands;
using RevokeCNCerts.Cli.Composition;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Engines.Darwin;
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

public sealed class Phase4CliIntegrationTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_P4CliTests_" + Guid.NewGuid().ToString("N"));

	public Phase4CliIntegrationTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void CommandRunnerEndToEndPlanApplyVerifyRestoreAcrossPhase4Adapters() {
		// 1. Ephemeral catalog with 1 CN root + 1 US legit root.
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=Phase4 E2E CN Root, O=CFCA, C=CN");
		var legitRoot = EphemeralCertFactory.CreateRootCa("CN=Phase4 E2E US Root, O=Legit, C=US");
		var catalogDir = EphemeralCertFactory.WriteValidCatalogDirectory(
			Path.Combine(_tempRoot, "catalog"),
			serial: 1,
			[(EphemeralCertFactory.CreateEntry("cn-root", "Phase4 CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High), cnRoot)],
			[cnRoot, legitRoot]);

		// 2. Fixture: Thunderbird unlocked profile.
		var tbRoot = Path.Combine(_tempRoot, "Thunderbird");
		_ = CreateNssProfile(Path.Combine(tbRoot, "Profiles", "main.default-esr"));
		File.WriteAllText(
			Path.Combine(tbRoot, "profiles.ini"),
			"[Profile0]\nName=default-esr\nIsRelative=1\nPath=Profiles/main.default-esr\n",
			new UTF8Encoding(false));

		// 3. Fixture: MSYS2 installation.
		var msys2Root = Path.Combine(_tempRoot, "msys64");
		Directory.CreateDirectory(Path.Combine(msys2Root, "etc", "pki", "ca-trust", "source", "blacklist"));
		Directory.CreateDirectory(Path.Combine(msys2Root, "etc", "pki", "ca-trust", "extracted", "pem"));
		Directory.CreateDirectory(Path.Combine(msys2Root, "usr", "bin"));
		File.WriteAllText(Path.Combine(msys2Root, "usr", "bin", "bash.exe"), "");
		File.WriteAllText(Path.Combine(msys2Root, "usr", "bin", "update-ca-trust"), "");
		var msysBundle = Path.Combine(msys2Root, "etc", "pki", "ca-trust", "extracted", "pem", "tls-ca-bundle.pem");
		File.WriteAllText(msysBundle, cnRoot.Pem + legitRoot.Pem);

		// 4. Fixture: JetBrains IDE jbr/lib/security/cacerts.
		var fakeHome = Path.Combine(_tempRoot, "home", "user");
		var jbCacerts = Path.Combine(fakeHome, "AppData", "Local", "Programs", "Rider", "jbr", "lib", "security", "cacerts");
		Directory.CreateDirectory(Path.GetDirectoryName(jbCacerts)!);
		File.WriteAllBytes(
			jbCacerts,
			new JksKeyStore(trustedCerts: [
				new JksTrustedCertEntry("cn-root", 1700000000000L, "X.509", cnRoot.RawDer),
				new JksTrustedCertEntry("legit-root", 1700000001000L, "X.509", legitRoot.RawDer)
			]).Serialize());

		// 5. Wire Windows OS + Thunderbird + Git + MSYS2 + JetBrains adapters into CommandRunner.
		var winStore = new WindowsStoreEngineTests.InMemoryWindowsCertificateStore();
		var winEngine = new WindowsStoreEngine(winStore, DisallowedOnlyCodeSigningPolicyProvider.Instance);
		var gitRunner = new FakeGitRunner { GlobalBackend = "openssl" };
		var msysRunner = new FakeMsys2Runner(msysBundle, cnRoot.Pem + legitRoot.Pem, legitRoot.Pem);
		var jvmEngine = new JvmCacertsEngine(new FailingKeytoolRunner(), NoOpFileOwnershipRestorer.Instance);

		var osChecker = new OsTrustInheritanceChecker(
			winEngine,
			new MacOsTrustEngine(gitRunner),
			new LinuxPkiEngine(gitRunner, NoOpFileOwnershipRestorer.Instance),
			platformOverride: "windows");

		var adapters = new ITargetAdapter[] {
			new WindowsOsAdapter(winEngine),
			new ThunderbirdAdapter(new NssEngine(new FakeLockChecker(), NoOpFileOwnershipRestorer.Instance), [tbRoot]),
			new GitAdapter(gitRunner, osChecker, new FakeLocator("git"), platformOverride: "windows", envVarReader: static _ => null),
			new Msys2Adapter(msysRunner, NoOpFileOwnershipRestorer.Instance, [msys2Root], userHomeOverride: fakeHome),
			new JetBrainsAdapter(jvmEngine, [Path.Combine(fakeHome, "AppData", "Local", "Programs")], fakeHome)
		};

		var sysPaths = BuildPaths(Path.Combine(_tempRoot, "sys"));
		var usrPaths = BuildPaths(Path.Combine(_tempRoot, "usr"));
		var priv = new AlwaysElevatedChecker();
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var orchestrator = new RevocationOrchestrator(adapters, priv, backup, platformKeyOverride: "windows");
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
			new BrowserPolicyRuntimeOptions());

		var stdOut = new StringWriter();
		var stdErr = new StringWriter();
		var runner = new CommandRunner(services, stdOut, stdErr, isNonInteractive: true);

		// Phase A: plan
		var planExit = runner.RunPlan(new PolicyCommandOptions {
			CatalogPath = catalogDir,
			Scope = TargetScope.All
		});
		Assert.Equal(ExitCodes.Ok, planExit);

		// Phase B: apply
		var applyExit = runner.RunApply(new ApplyCommandOptions {
			CatalogPath = catalogDir,
			Scope = TargetScope.All,
			Yes = true
		});
		Assert.True(applyExit == ExitCodes.Ok, $"Apply failed: {stdErr} / {stdOut}");
		Assert.Equal("schannel", gitRunner.SystemBackend);
		Assert.Equal("schannel", gitRunner.GlobalBackend);
		Assert.Single(jvmEngine.ListTrustedCerts(jbCacerts));
		Assert.True(File.Exists(sysPaths.ConfigFile));
		Assert.True(File.Exists(sysPaths.StateFile));
		Assert.True(File.Exists(usrPaths.StateFile));
		var persistedSysLedger = StateLedgerStore.LoadOrEmpty(sysPaths.StateFile);
		var persistedUsrLedger = StateLedgerStore.LoadOrEmpty(usrPaths.StateFile);
		Assert.Contains(persistedSysLedger.Adapters.Values, static e => e.AdapterId == GitAdapter.AdapterId && e.Scope == TargetScope.System);
		Assert.Contains(persistedSysLedger.Adapters.Values, static e => e.AdapterId == Msys2Adapter.AdapterId && e.Scope == TargetScope.System);
		Assert.DoesNotContain(persistedSysLedger.Adapters.Values, static e => e.AdapterId == ThunderbirdAdapter.AdapterId);
		Assert.Contains(persistedUsrLedger.Adapters.Values, static e => e.AdapterId == ThunderbirdAdapter.AdapterId && e.Scope == TargetScope.User);
		Assert.Contains(persistedUsrLedger.Adapters.Values, static e => e.AdapterId == JetBrainsAdapter.AdapterId && e.Scope == TargetScope.User);

		// Phase C: verify -> MUST be compliant (0)!
		var verifyExit = runner.RunVerify(new VerifyCommandOptions {
			CatalogPath = catalogDir
		});
		Assert.True(verifyExit == ExitCodes.Ok, $"Verify drifted after apply: {stdOut} / {stdErr}");

		// Phase D: restore -> MUST restore every Phase 4 target cleanly!
		var restoreExit = runner.RunRestore(new RestoreCommandOptions {
			Scope = TargetScope.All
		});
		Assert.True(restoreExit == ExitCodes.Ok, $"Restore failed: {stdErr} / {stdOut}");
		Assert.Equal("openssl", gitRunner.GlobalBackend);
		Assert.Null(gitRunner.SystemBackend);
		Assert.Equal(2, jvmEngine.ListTrustedCerts(jbCacerts).Count);
		Assert.False(File.Exists(Path.Combine(msys2Root, "etc", "pki", "ca-trust", "source", "blacklist", $"revokecncerts-{cnRoot.Sha256}.p11-kit")));

		// Verify after restore MUST detect drift (exit code 2)!
		var verifyAfterRestore = runner.RunVerify(new VerifyCommandOptions {
			CatalogPath = catalogDir
		});
		Assert.Equal(ExitCodes.Drifted, verifyAfterRestore);
	}

	private static string CreateNssProfile(string dir) {
		Directory.CreateDirectory(dir);
		NssKey4ReaderTests.CreateSyntheticPbes2Key4Db(
			Path.Combine(dir, "key4.db"),
			"",
			RandomNumberGenerator.GetBytes(32),
			use14ByteNssIv: true);

		using var conn = new SqliteConnection($"Data Source={Path.Combine(dir, "cert9.db")};Pooling=False");
		conn.Open();
		using var cmd = conn.CreateCommand();
		cmd.CommandText = """
			CREATE TABLE nssPublic (
				id PRIMARY KEY UNIQUE ON CONFLICT ABORT,
				a0, a1, a2, a3, a11, a80, a81, a82, a101, a102, a170,
				ace536358, ace536359, ace53635a, ace53635b, ace536360, ace5363b4, ace5363b5
			);
			""";
		cmd.ExecuteNonQuery();
		return Path.GetFullPath(dir);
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

	private sealed class FakeLockChecker : INssProfileLockChecker {
		public bool IsProfileLocked(string profileDir) => false;
	}

	private sealed class FakeLocator(params string[] available) : IRuntimeExecutableLocator {
		private readonly HashSet<string> _avail = new(available, StringComparer.OrdinalIgnoreCase);
		public string? FindExecutable(params string[] commandNames) =>
			commandNames.FirstOrDefault(n => _avail.Contains(n));
	}

	private sealed class FailingKeytoolRunner : IProcessRunner {
		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) => new(1, "", "");
	}

	private sealed class DummyScheduleEngine : IScheduleEngine {
		public ScheduleStatus Install(string executablePath, TargetScope scope) => new(true, "dummy", "ok");
		public ScheduleStatus Remove(TargetScope scope) => new(false, "dummy", "removed");
		public ScheduleStatus GetStatus(TargetScope scope) => new(false, "dummy", "none");
	}

	private sealed class FakeMsys2Runner(string bundlePath, string dirtyPem, string cleanPem) : IProcessRunner {
		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) {
			var blacklistDir = Path.Combine(Path.GetDirectoryName(Path.GetDirectoryName(Path.GetDirectoryName(bundlePath)!)!)!, "source", "blacklist");
			var hasBlacklist = Directory.Exists(blacklistDir) && Directory.EnumerateFiles(blacklistDir, "*.p11-kit").Any();
			File.WriteAllText(bundlePath, hasBlacklist ? cleanPem : dirtyPem);
			return new(0, "", "");
		}
	}

	private sealed class FakeGitRunner : IProcessRunner {
		public string? GlobalBackend { get; set; }
		public string? SystemBackend { get; set; }

		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) {
			if (args.Count >= 3 && args[0] == "config") {
				if (args[1] == "--get" && args[2] == "http.sslBackend") {
					var val = GlobalBackend ?? SystemBackend;
					return val is null ? new(1, "", "") : new(0, val + "\n", "");
				}

				var isGlobal = args[1] == "--global";
				if (args.Count >= 4 && args[2] == "--get" && args[3] == "http.sslBackend") {
					var val = isGlobal ? GlobalBackend : SystemBackend;
					return val is null ? new(1, "", "") : new(0, val + "\n", "");
				}

				if (args.Count >= 4 && args[2] == "--unset" && args[3] == "http.sslBackend") {
					if (isGlobal) {
						GlobalBackend = null;
					}
					else {
						SystemBackend = null;
					}

					return new(0, "", "");
				}

				if (args.Count >= 4 && args[2] == "http.sslBackend") {
					if (isGlobal) {
						GlobalBackend = args[3];
					}
					else {
						SystemBackend = args[3];
					}

					return new(0, "", "");
				}
			}

			return new(0, "", "");
		}
	}
}
