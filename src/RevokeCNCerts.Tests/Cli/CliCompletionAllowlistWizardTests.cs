using System.Security.Cryptography;
using System.Text;

using Microsoft.Data.Sqlite;

using RevokeCNCerts.Adapters.Apps;
using RevokeCNCerts.Adapters.Browsers;
using RevokeCNCerts.Adapters.Os;
using RevokeCNCerts.Cli.Commands;
using RevokeCNCerts.Cli.Composition;
using RevokeCNCerts.Cli.Ui;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Engines.Nss;
using RevokeCNCerts.Engines.Schedule;
using RevokeCNCerts.Engines.Windows;
using RevokeCNCerts.Tests.Engines;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Cli;

public sealed class CliCompletionAllowlistWizardTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_CliUxTests_" + Guid.NewGuid().ToString("N"));

	public CliCompletionAllowlistWizardTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public async Task CommandLineAppGeneratesShellCompletionsForAllSupportedShells() {
		var env = CreateEnv([], isElevated: false);
		var app = CommandLineFactory.Create(env.Runner);

		foreach (var shell in new[] { "bash", "zsh", "fish", "powershell" }) {
			var outWriter = new StringWriter();
			var errWriter = new StringWriter();
			var exit = await app.RunAsync(["completion", shell], new XenoAtom.CommandLine.CommandRunConfig {
				Out = outWriter,
				Error = errWriter
			}).ConfigureAwait(true);

			Assert.True(exit == 0, $"completion {shell} failed: {errWriter}");
			Assert.Contains("revokecncerts", outWriter.ToString(), StringComparison.OrdinalIgnoreCase);
		}
	}

	[Fact]
	public async Task PlanAndApplyHonorNoGlobalMaliciousCliSwitch() {
		var cnCert = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var globalBad = EphemeralCertFactory.CreateRootCa("CN=DarkMatter Root, C=AE");
		var catalogDir = EphemeralCertFactory.WriteValidCatalogDirectory(
			Path.Combine(_tempRoot, "cat-gm"),
			serial: 1,
			[
				(EphemeralCertFactory.CreateEntry("cn1", "CN Root", "CFCA", cnCert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High), cnCert),
				(EphemeralCertFactory.CreateEntry("gm1", "DarkMatter Root", "DarkMatter", globalBad, CertRegion.GlobalMalicious, CertCategory.RootCa, CertSeverity.High), globalBad)
			],
			[cnCert, globalBad]);

		var winStore = new WindowsStoreEngineTests.InMemoryWindowsCertificateStore();
		var winAdapter = new WindowsOsAdapter(new WindowsStoreEngine(winStore, DisallowedOnlyCodeSigningPolicyProvider.Instance));
		var env = CreateEnv([winAdapter], isElevated: true);
		var app = CommandLineFactory.Create(env.Runner);

		var applyExit = await app.RunAsync([
			"apply",
			"--catalog", catalogDir,
			"--scope", "system",
			"--no-global-malicious",
			"--yes"
		]).ConfigureAwait(true);

		Assert.Equal(ExitCodes.Ok, applyExit);
		var blocked = winStore.ListDisallowedSha256(System.Security.Cryptography.X509Certificates.StoreLocation.LocalMachine);
		Assert.Contains(cnCert.Sha256, blocked);
		Assert.DoesNotContain(globalBad.Sha256, blocked);

		var saved = ConfigStore.LoadOrDefault(env.SysPaths.ConfigFile);
		Assert.False(saved.Policy.IncludeGlobalMalicious);
	}

	[Fact]
	public async Task ExplicitPresetResetsOldConfigOverridesAndNegationFlagsUndoSavedBooleans() {
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var hkRoot = EphemeralCertFactory.CreateRootCa("CN=HK Root, C=HK");
		var globalBad = EphemeralCertFactory.CreateRootCa("CN=DarkMatter Root, C=AE");
		var bigTechCs = EphemeralCertFactory.CreateRootCa("CN=BigTech CS, C=CN");
		var catalogDir = EphemeralCertFactory.WriteValidCatalogDirectory(
			Path.Combine(_tempRoot, "cat-preset-reset"),
			serial: 1,
			[
				(EphemeralCertFactory.CreateEntry("cn1", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High), cnRoot),
				(EphemeralCertFactory.CreateEntry("hk1", "HK Root", "HKPost", hkRoot, CertRegion.HkMo, CertCategory.RootCa, CertSeverity.High), hkRoot),
				(EphemeralCertFactory.CreateEntry("gm1", "DarkMatter Root", "DarkMatter", globalBad, CertRegion.GlobalMalicious, CertCategory.RootCa, CertSeverity.High), globalBad),
				(EphemeralCertFactory.CreateEntry("cs1", "BigTech CS", "BigTech", bigTechCs, CertRegion.Cn, CertCategory.CodeSigning, CertSeverity.Medium, CodeSigningTier.BigTech, ["windows"]), bigTechCs)
			],
			[cnRoot, hkRoot, globalBad]);

		var winStore = new WindowsStoreEngineTests.InMemoryWindowsCertificateStore();
		var winAdapter = new WindowsOsAdapter(new WindowsStoreEngine(winStore, DisallowedOnlyCodeSigningPolicyProvider.Instance));
		var env = CreateEnv([winAdapter], isElevated: true);
		var app = CommandLineFactory.Create(env.Runner);

		// 1. Save strict + explicit overrides + --force-browser-policy into config.json
		Assert.Equal(ExitCodes.Ok, await app.RunAsync([
			"apply", "--catalog", catalogDir, "--scope", "system",
			"--preset", "strict", "--include-hk-mo", "--code-signing", "all",
			"--force-browser-policy", "--yes"
		]).ConfigureAwait(true));
		var afterStrict = ConfigStore.LoadOrDefault(env.SysPaths.ConfigFile);
		Assert.True(afterStrict.ForceBrowserPolicy);
		Assert.Contains(bigTechCs.Sha256, winStore.ListDisallowedSha256(System.Security.Cryptography.X509Certificates.StoreLocation.LocalMachine));

		// 2. Switching to --preset ca-only MUST clear stale code_signing=all & include_hk_mo=true!
		Assert.Equal(ExitCodes.Ok, await app.RunAsync([
			"apply", "--catalog", catalogDir, "--scope", "system",
			"--preset", "ca-only", "--no-force-browser-policy", "--yes"
		]).ConfigureAwait(true));
		var afterCaOnly = ConfigStore.LoadOrDefault(env.SysPaths.ConfigFile);
		Assert.Equal("ca-only", afterCaOnly.Policy.Preset);
		Assert.Null(afterCaOnly.Policy.IncludeHkMo);
		Assert.Null(afterCaOnly.Policy.CodeSigning);
		Assert.False(afterCaOnly.ForceBrowserPolicy);

		var blockedAfterCaOnly = winStore.ListDisallowedSha256(System.Security.Cryptography.X509Certificates.StoreLocation.LocalMachine);
		Assert.Contains(cnRoot.Sha256, blockedAfterCaOnly);
		Assert.Contains(globalBad.Sha256, blockedAfterCaOnly);
		Assert.DoesNotContain(hkRoot.Sha256, blockedAfterCaOnly);
		Assert.DoesNotContain(bigTechCs.Sha256, blockedAfterCaOnly);

		// 3. Paired negation switches undo saved booleans without passing --preset, and export supports --no-global-malicious!
		Assert.Equal(ExitCodes.Ok, await app.RunAsync([
			"apply", "--catalog", catalogDir, "--scope", "system",
			"--include-hk-mo", "--no-global-malicious", "--yes"
		]).ConfigureAwait(true));
		Assert.Equal(ExitCodes.Ok, await app.RunAsync([
			"apply", "--catalog", catalogDir, "--scope", "system",
			"--no-hk-mo", "--include-global-malicious", "--yes"
		]).ConfigureAwait(true));
		var afterToggle = ConfigStore.LoadOrDefault(env.SysPaths.ConfigFile);
		Assert.False(afterToggle.Policy.IncludeHkMo);
		Assert.True(afterToggle.Policy.IncludeGlobalMalicious);

		var nixOut = Path.Combine(_tempRoot, "export-no-gm.nix");
		Assert.Equal(ExitCodes.Ok, await app.RunAsync([
			"export", "nixos", "--catalog", catalogDir, "--scope", "system",
			"--preset", "ca-only", "--no-global-malicious", "--output", nixOut
		]).ConfigureAwait(true));
		var nixText = File.ReadAllText(nixOut, Encoding.UTF8);
		Assert.Contains(cnRoot.Sha256, nixText, StringComparison.Ordinal);
		Assert.DoesNotContain(globalBad.Sha256, nixText, StringComparison.Ordinal);
	}

	[Fact]
	public async Task AllowlistCommandsAddListRemoveValidateSha256AndEnforceElevation() {
		var envUnpriv = CreateEnv([], isElevated: false);
		var appUnpriv = CommandLineFactory.Create(envUnpriv.Runner);

		// Modifying system allowlist without elevation MUST return ExitCodes.ElevationRequired (3)!
		var elevExit = await appUnpriv.RunAsync([
			"allowlist", "add",
			"--org", "MyBank",
			"--scope", "system"
		]).ConfigureAwait(true);
		Assert.Equal(ExitCodes.ElevationRequired, elevExit);

		// Invalid SHA-256 MUST fail with ExitCodes.Error (1)!
		var badShaExit = await appUnpriv.RunAsync([
			"allowlist", "add",
			"--sha256", "not-a-sha256",
			"--scope", "user"
		]).ConfigureAwait(true);
		Assert.Equal(ExitCodes.Error, badShaExit);

		// Valid add (with colon separators + uppercase normalization) in user scope!
		var validSha = new string('A', 64);
		var addExit = await appUnpriv.RunAsync([
			"allowlist", "add",
			"--sha256", validSha[..32] + ":" + validSha[32..],
			"--org", "TrustedBank",
			"--scope", "user"
		]).ConfigureAwait(true);
		Assert.Equal(ExitCodes.Ok, addExit);

		var listExit = await appUnpriv.RunAsync(["allowlist", "list", "--scope", "user", "--format", "json"]).ConfigureAwait(true);
		Assert.Equal(ExitCodes.Ok, listExit);
		Assert.Contains(validSha.ToLowerInvariant(), envUnpriv.StdOut.ToString(), StringComparison.Ordinal);
		Assert.Contains("TrustedBank", envUnpriv.StdOut.ToString(), StringComparison.Ordinal);

		var removeExit = await appUnpriv.RunAsync([
			"allowlist", "remove",
			"--sha256", validSha,
			"--org", "TrustedBank",
			"--scope", "user"
		]).ConfigureAwait(true);
		Assert.Equal(ExitCodes.Ok, removeExit);

		var finalCfg = ConfigStore.LoadOrDefault(envUnpriv.UsrPaths.ConfigFile);
		Assert.Empty(finalCfg.Allowlist.Sha256);
		Assert.Empty(finalCfg.Allowlist.Orgs);
	}

	[Fact]
	public void InteractiveWizardPopulatesDetectedTargetsAndPrimaryPasswordLockedWarnings() {
		var tbRoot = Path.Combine(_tempRoot, "Thunderbird");
		var lockedProfile = Path.Combine(tbRoot, "Profiles", "corp.locked");
		Directory.CreateDirectory(lockedProfile);
		NssKey4ReaderTests.CreateSyntheticPbes2Key4Db(
			Path.Combine(lockedProfile, "key4.db"),
			"SecretMasterPass!",
			RandomNumberGenerator.GetBytes(32),
			use14ByteNssIv: true);
		using (var conn = new SqliteConnection($"Data Source={Path.Combine(lockedProfile, "cert9.db")};Pooling=False")) {
			conn.Open();
			using var cmd = conn.CreateCommand();
			cmd.CommandText = "CREATE TABLE nssPublic (id PRIMARY KEY UNIQUE ON CONFLICT ABORT, a0, a1, a2, a3, a11, a80, a81, a82, a101, a102, a170, ace536358, ace536359, ace53635a, ace53635b, ace536360, ace5363b4, ace5363b5);";
			cmd.ExecuteNonQuery();
		}

		File.WriteAllText(
			Path.Combine(tbRoot, "profiles.ini"),
			"[Profile0]\nName=corp\nIsRelative=1\nPath=Profiles/corp.locked\n",
			new UTF8Encoding(false));

		var tbAdapter = new ThunderbirdAdapter(new NssEngine(new FakeLockChecker(), NoOpFileOwnershipRestorer.Instance), [tbRoot]);
		var env = CreateEnv([tbAdapter], isElevated: false);
		var wizard = new InteractiveWizard(env.Runner);

		WizardContext? captured = null;
		var exit = wizard.RunWithPrompt(new WizardOptions { Scope = TargetScope.User }, ctx => {
			captured = ctx;
			return new WizardPromptResult(Confirmed: false, InstallSchedule: false, new WizardSelectionModel());
		});

		Assert.Equal(ExitCodes.Ok, exit);
		Assert.NotNull(captured);
		Assert.Contains(captured.DetectedTargets!, static t => t.Contains("app-thunderbird", StringComparison.Ordinal));
		Assert.Contains(captured.Warnings!, static w => w.Contains("PrimaryPasswordLocked", StringComparison.Ordinal));
	}

	private TestEnv CreateEnv(IReadOnlyList<ITargetAdapter> adapters, bool isElevated) {
		var sysPaths = BuildPaths(Path.Combine(_tempRoot, "sys_" + Guid.NewGuid().ToString("N")));
		var usrPaths = BuildPaths(Path.Combine(_tempRoot, "usr_" + Guid.NewGuid().ToString("N")));
		var priv = new FixedPrivilegeChecker(isElevated);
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
		return new TestEnv(runner, sysPaths, usrPaths, stdOut, stdErr);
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

	private sealed record TestEnv(CommandRunner Runner, ScopedPaths SysPaths, ScopedPaths UsrPaths, StringWriter StdOut, StringWriter StdErr);

	private sealed class FixedPrivilegeChecker(bool elevated) : IPrivilegeChecker {
		public bool IsElevated() => elevated;
	}

	private sealed class FakeLockChecker : INssProfileLockChecker {
		public bool IsProfileLocked(string profileDir) => false;
	}

	private sealed class DummyScheduleEngine : IScheduleEngine {
		public ScheduleStatus Install(string executablePath, TargetScope scope) => new(true, "dummy", "ok");
		public ScheduleStatus Remove(TargetScope scope) => new(false, "dummy", "removed");
		public ScheduleStatus GetStatus(TargetScope scope) => new(false, "dummy", "none");
	}
}
