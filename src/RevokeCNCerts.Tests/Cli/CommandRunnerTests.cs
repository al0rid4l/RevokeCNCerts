using System.Text;
using System.Text.Json;

using RevokeCNCerts.Cli.Commands;
using RevokeCNCerts.Cli.Composition;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Serialization;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Engines.Schedule;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Cli;

public sealed class CommandRunnerTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_CliTests_" + Guid.NewGuid().ToString("N"));
	private readonly string _catalogDir;
	private readonly string _rootSha;
	private readonly string _hkSha;

	public CommandRunnerTests() {
		Directory.CreateDirectory(_tempRoot);
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var hkRoot = EphemeralCertFactory.CreateRootCa("CN=HK Root, C=HK");
		var trusted = EphemeralCertFactory.CreateRootCa("CN=Trusted Global, C=US");

		_rootSha = cnRoot.Sha256;
		_hkSha = hkRoot.Sha256;

		var cnEntry = EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var hkEntry = EphemeralCertFactory.CreateEntry("hk-root", "HK Root", "HKPost", hkRoot, CertRegion.HkMo, CertCategory.RootCa, CertSeverity.High);

		_catalogDir = Path.Combine(_tempRoot, "catalog");
		EphemeralCertFactory.WriteValidCatalogDirectory(_catalogDir, serial: 12, [(cnEntry, cnRoot), (hkEntry, hkRoot)], [trusted, cnRoot, hkRoot]);
	}

	[Fact]
	public void PlanReturnsOkWithoutModifyingConfigOrState() {
		var env = CreateTestEnv(isElevated: false);
		var exitCode = env.Runner.RunPlan(new PolicyCommandOptions { CatalogPath = _catalogDir, Scope = TargetScope.User });

		Assert.Equal(ExitCodes.Ok, exitCode);
		Assert.False(File.Exists(env.UserPaths.ConfigFile));
		Assert.False(File.Exists(env.UserPaths.StateFile));
		Assert.Empty(env.Adapter.Store);
	}

	[Fact]
	public void NonElevatedApplySystemScopeReturnsExitCode3AndWritesNothing() {
		var env = CreateTestEnv(isElevated: false);
		var exitCode = env.Runner.RunApply(new ApplyCommandOptions { CatalogPath = _catalogDir, Scope = TargetScope.System, Yes = true });

		Assert.Equal(ExitCodes.ElevationRequired, exitCode);
		Assert.False(File.Exists(env.SystemPaths.ConfigFile));
		Assert.False(File.Exists(env.SystemPaths.StateFile));
		Assert.Empty(env.Adapter.Store);
	}

	[Fact]
	public async Task ApplyPersistsConfigUnlessNoSaveAndSyncRunsOfflineAsync() {
		var env = CreateTestEnv(isElevated: true);

		// First apply with --no-save does NOT write config.json
		var noSaveCode = env.Runner.RunApply(new ApplyCommandOptions {
			CatalogPath = _catalogDir,
			Scope = TargetScope.System,
			Preset = "strict",
			IncludeHkMo = true,
			Yes = true,
			NoSave = true
		});
		Assert.Equal(ExitCodes.Ok, noSaveCode);
		Assert.False(File.Exists(env.SystemPaths.ConfigFile));

		// Apply without --no-save writes config.json
		var saveCode = env.Runner.RunApply(new ApplyCommandOptions {
			CatalogPath = _catalogDir,
			Scope = TargetScope.System,
			Preset = "strict",
			IncludeHkMo = true,
			Yes = true,
			NoSave = false
		});
		Assert.Equal(ExitCodes.Ok, saveCode);
		Assert.True(File.Exists(env.SystemPaths.ConfigFile));
		var savedConfig = ConfigStore.LoadOrDefault(env.SystemPaths.ConfigFile);
		Assert.Equal("strict", savedConfig.Policy.Preset);
		Assert.True(savedConfig.Policy.IncludeHkMo);

		// Simulate drift then run offline sync --quiet: must make ZERO HTTP calls and re-apply both certs!
		env.Adapter.Store.Clear();
		var syncCode = await env.Runner.RunSyncAsync(
			new SyncCommandOptions { CatalogPath = _catalogDir, Scope = TargetScope.System, Quiet = true, WithDbUpdate = false },
			TestContext.Current.CancellationToken).ConfigureAwait(true);

		Assert.Equal(ExitCodes.Ok, syncCode);
		Assert.Equal(0, env.HttpClient.CallCount);
		Assert.Contains(_rootSha, env.Adapter.Store);
		Assert.Contains(_hkSha, env.Adapter.Store);
	}

	[Fact]
	public void RestorePerformsLogicalUndoAndRemovesScheduledTask() {
		var env = CreateTestEnv(isElevated: true);
		Assert.Equal(ExitCodes.Ok, env.Runner.RunApply(new ApplyCommandOptions { CatalogPath = _catalogDir, Scope = TargetScope.System, Yes = true }));
		Assert.Contains(_rootSha, env.Adapter.Store);

		var restoreCode = env.Runner.RunRestore(new RestoreCommandOptions { Scope = TargetScope.System });
		Assert.Equal(ExitCodes.Ok, restoreCode);
		Assert.Empty(env.Adapter.Store);
		Assert.Equal(1, env.Schedule.RemoveCallCount);
	}

	[Fact]
	public void PartialFailureRestoreStillRemovesScheduledTaskToPreventResurrection() {
		var env = CreateTestEnv(isElevated: true);
		Assert.Equal(ExitCodes.Ok, env.Runner.RunApply(new ApplyCommandOptions { CatalogPath = _catalogDir, Scope = TargetScope.System, Yes = true }));
		env.Adapter.FailOnRestore = true;

		var restoreCode = env.Runner.RunRestore(new RestoreCommandOptions { Scope = TargetScope.System });
		Assert.Equal(ExitCodes.Error, restoreCode);
		Assert.Equal(1, env.Schedule.RemoveCallCount);
		Assert.Contains("prevent policy resurrection", env.StdErr.ToString(), StringComparison.OrdinalIgnoreCase);
	}

	[Fact]
	public void ScopeAllPartitionsSystemAndUserLedgersAndBaselinesCleanly() {
		var userFile = Path.Combine(_tempRoot, "profile-cert9.db");
		File.WriteAllText(userFile, "ORIGINAL-CLEAN-BYTES", new UTF8Encoding(false));

		var sysAdapter = new InMemoryTargetAdapter();
		var userAdapter = new UserFileTargetAdapter(userFile);

		// 1. Elevated apply (--scope all): system target -> SystemPaths, user target -> UserPaths + UserPaths.BaselineDir
		var elevated = CreateMultiAdapterEnv(isElevated: true, [sysAdapter, userAdapter]);
		Assert.Equal(ExitCodes.Ok, elevated.Runner.RunApply(new ApplyCommandOptions {
			CatalogPath = _catalogDir,
			Scope = TargetScope.All,
			Yes = true
		}));

		var sysLedger = StateLedgerStore.LoadOrEmpty(elevated.SystemPaths.StateFile);
		var usrLedger = StateLedgerStore.LoadOrEmpty(elevated.UserPaths.StateFile);
		Assert.Contains("os-fake::system", sysLedger.Adapters.Keys);
		Assert.DoesNotContain("browser-userfile::user-profile", sysLedger.Adapters.Keys);
		Assert.Contains("browser-userfile::user-profile", usrLedger.Adapters.Keys);
		Assert.Empty(BaselineBackupManager.LoadManifest(elevated.SystemPaths.BaselineDir).Files);
		Assert.Single(BaselineBackupManager.LoadManifest(elevated.UserPaths.BaselineDir).Files);

		// 2. Subsequent non-elevated apply --scope user MUST NOT overwrite original clean baseline in UserPaths.BaselineDir
		var nonElevated = CreateMultiAdapterEnv(isElevated: false, [sysAdapter, userAdapter], elevated.SystemPaths, elevated.UserPaths);
		Assert.Equal(ExitCodes.Ok, nonElevated.Runner.RunApply(new ApplyCommandOptions {
			CatalogPath = _catalogDir,
			Scope = TargetScope.User,
			Yes = true
		}));

		// 3. Non-elevated restore --scope user restores the user target completely (including --raw-baseline --force returning original clean bytes)
		Assert.Equal(ExitCodes.Ok, nonElevated.Runner.RunRestore(new RestoreCommandOptions {
			Scope = TargetScope.User,
			RawBaseline = true,
			Force = true
		}));
		Assert.Equal("ORIGINAL-CLEAN-BYTES", File.ReadAllText(userFile, Encoding.UTF8));
		Assert.Contains(_rootSha, sysAdapter.Store);
	}

	[Fact]
	public void CrossScopeApplyAllReconcilesAllowlistRemovalForPreviouslyUserAppliedTarget() {
		var userFile = Path.Combine(_tempRoot, "cross-scope-cert9.db");
		File.WriteAllText(userFile, "CLEAN", new UTF8Encoding(false));

		var sysAdapter = new InMemoryTargetAdapter();
		var userAdapter = new UserFileTargetAdapter(userFile);

		// 1. Non-elevated user apply writes to UserPaths.StateFile
		var nonElevated = CreateMultiAdapterEnv(isElevated: false, [sysAdapter, userAdapter]);
		Assert.Equal(ExitCodes.Ok, nonElevated.Runner.RunApply(new ApplyCommandOptions {
			CatalogPath = _catalogDir,
			Scope = TargetScope.User,
			Yes = true
		}));
		Assert.Contains(_rootSha, userAdapter.Store);

		// 2. User allowlists CFCA, then elevated apply --scope all runs: MUST remove _rootSha from user target!
		Assert.Equal(ExitCodes.Ok, nonElevated.Runner.RunAllowlistAdd(new AllowlistCommandOptions {
			Orgs = ["CFCA"],
			Scope = TargetScope.User
		}));

		var elevated = CreateMultiAdapterEnv(isElevated: true, [sysAdapter, userAdapter], nonElevated.SystemPaths, nonElevated.UserPaths);
		Assert.Equal(ExitCodes.Ok, elevated.Runner.RunApply(new ApplyCommandOptions {
			CatalogPath = _catalogDir,
			Scope = TargetScope.All,
			Yes = true
		}));
		Assert.DoesNotContain(_rootSha, userAdapter.Store);
	}

	[Fact]
	public void ElevatedApplyMigratesLegacySystemStoredUserLedgerAndBaselineToUserPaths() {
		var userFile = Path.Combine(_tempRoot, "legacy-cert9.db");
		File.WriteAllText(userFile, "LEGACY-ORIGINAL", new UTF8Encoding(false));

		var sysAdapter = new InMemoryTargetAdapter();
		var userAdapter = new UserFileTargetAdapter(userFile);
		var elevated = CreateMultiAdapterEnv(isElevated: true, [sysAdapter, userAdapter]);

		// Simulate legacy v0.1.0-v0.1.2 state: user target recorded in SystemPaths.StateFile + SystemPaths.BaselineDir
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		_ = backup.CaptureFirstTouchIfAbsent(elevated.SystemPaths.BaselineDir, userAdapter.Id, userFile, isUserScope: false);
		File.WriteAllText(userFile, "MODIFIED:" + _rootSha, new UTF8Encoding(false));
		userAdapter.Store.Add(_rootSha);
		backup.RecordPostApplyFileHash(elevated.SystemPaths.BaselineDir, userFile, isUserScope: false);

		var legacySysLedger = new OwnedLedger(
			1,
			12,
			DateTimeOffset.UtcNow,
			new Dictionary<string, AdapterLedgerEntry>(StringComparer.Ordinal) {
				["browser-userfile::user-profile"] = new(userAdapter.Id, "user-profile", [_rootSha], [], TargetScope.User)
			});
		new StateLedgerStore(NoOpFileOwnershipRestorer.Instance).Save(elevated.SystemPaths.StateFile, legacySysLedger, isUserScope: false);

		// Elevated apply migrates ledger entry + original clean baseline into UserPaths!
		Assert.Equal(ExitCodes.Ok, elevated.Runner.RunApply(new ApplyCommandOptions {
			CatalogPath = _catalogDir,
			Scope = TargetScope.All,
			Yes = true
		}));

		var migratedSys = StateLedgerStore.LoadOrEmpty(elevated.SystemPaths.StateFile);
		var migratedUsr = StateLedgerStore.LoadOrEmpty(elevated.UserPaths.StateFile);
		Assert.DoesNotContain("browser-userfile::user-profile", migratedSys.Adapters.Keys);
		Assert.Contains("browser-userfile::user-profile", migratedUsr.Adapters.Keys);
		Assert.Empty(BaselineBackupManager.LoadManifest(elevated.SystemPaths.BaselineDir).Files);
		Assert.Single(BaselineBackupManager.LoadManifest(elevated.UserPaths.BaselineDir).Files);

		// Subsequent raw-baseline restore recovers exact LEGACY-ORIGINAL bytes!
		Assert.Equal(ExitCodes.Ok, elevated.Runner.RunRestore(new RestoreCommandOptions {
			Scope = TargetScope.All,
			RawBaseline = true,
			Force = true
		}));
		Assert.Equal("LEGACY-ORIGINAL", File.ReadAllText(userFile, Encoding.UTF8));
	}

	[Fact]
	public void VerifyJsonWorksOnFreshPcAndReturnsZeroAfterApply() {
		var env = CreateTestEnv(isElevated: true);
		var freshCode = env.Runner.RunVerify(new VerifyCommandOptions { CatalogPath = _catalogDir, Format = "json" });
		Assert.Equal(ExitCodes.Drifted, freshCode);
		var freshSummary = JsonSerializer.Deserialize(env.StdOut.ToString(), CoreJsonContext.Default.VerifySummary);
		Assert.NotNull(freshSummary);
		Assert.False(freshSummary.HasEverApplied);

		env.StdOut.GetStringBuilder().Clear();
		Assert.Equal(ExitCodes.Ok, env.Runner.RunApply(new ApplyCommandOptions { CatalogPath = _catalogDir, Scope = TargetScope.System, Yes = true }));
		env.StdOut.GetStringBuilder().Clear();

		var afterCode = env.Runner.RunVerify(new VerifyCommandOptions { CatalogPath = _catalogDir, Format = "json" });
		Assert.Equal(ExitCodes.Ok, afterCode);
		var afterSummary = JsonSerializer.Deserialize(env.StdOut.ToString(), CoreJsonContext.Default.VerifySummary);
		Assert.NotNull(afterSummary);
		Assert.True(afterSummary.HasEverApplied);
	}

	[Fact]
	public void DbCheckAndExportCommandsWorkEndToEnd() {
		var env = CreateTestEnv(isElevated: false);
		Assert.Equal(ExitCodes.Ok, env.Runner.RunDbCheck(_catalogDir));

		var nixOut = Path.Combine(_tempRoot, "out.nix");
		Assert.Equal(ExitCodes.Ok, env.Runner.RunExportNixos(new ExportCommandOptions { CatalogPath = _catalogDir, OutputPath = nixOut }));
		Assert.True(File.Exists(nixOut));
		Assert.Contains(_rootSha, File.ReadAllText(nixOut, Encoding.UTF8), StringComparison.Ordinal);

		var bundleOut = Path.Combine(_tempRoot, "out-bundle.pem");
		Assert.Equal(ExitCodes.Ok, env.Runner.RunExportBundle(new ExportCommandOptions { CatalogPath = _catalogDir, OutputPath = bundleOut }));
		Assert.True(File.Exists(bundleOut));
		Assert.Empty(CaBundleEngine.FindPresentRevokedRoots(bundleOut, new HashSet<string>(StringComparer.OrdinalIgnoreCase) { _rootSha }));

		// Tampered catalog fails db check with exit code 1.
		File.WriteAllText(Path.Combine(_catalogDir, "certs", _rootSha + ".pem"), "tampered");
		Assert.Equal(ExitCodes.Error, env.Runner.RunDbCheck(_catalogDir));
	}

	[Fact]
	public void DbListAcceptsSnakeCaseAndPascalCaseFilters() {
		var env = CreateTestEnv(isElevated: false);
		var exitSnake = env.Runner.RunDbList(new DbListCommandOptions {
			CatalogPath = _catalogDir,
			Region = "hk_mo",
			Category = "root_ca"
		});

		Assert.Equal(ExitCodes.Ok, exitSnake);
		var snakeOutput = env.StdOut.ToString();
		Assert.Contains("hk-root", snakeOutput, StringComparison.Ordinal);
		Assert.DoesNotContain("cn-root", snakeOutput, StringComparison.Ordinal);

		env.StdOut.GetStringBuilder().Clear();
		var exitPascal = env.Runner.RunDbList(new DbListCommandOptions {
			CatalogPath = _catalogDir,
			Region = "HkMo",
			Category = "RootCa"
		});

		Assert.Equal(ExitCodes.Ok, exitPascal);
		Assert.Contains("hk-root", env.StdOut.ToString(), StringComparison.Ordinal);
		Assert.True(CommandRunner.MatchesEnumFilter("GlobalMalicious", "global_malicious"));
		Assert.True(CommandRunner.MatchesEnumFilter("CrossSignedCa", "cross_signed_ca"));
		Assert.True(CommandRunner.MatchesEnumFilter("CrossSignedCa", "cross-signed-ca"));
		Assert.False(CommandRunner.MatchesEnumFilter("Cn", "hk_mo"));
	}

	private TestEnv CreateTestEnv(bool isElevated) {
		var adapter = new InMemoryTargetAdapter();
		var multi = CreateMultiAdapterEnv(isElevated, [adapter]);
		return new TestEnv(multi.Runner, adapter, multi.HttpClient, multi.Schedule, multi.SystemPaths, multi.UserPaths, multi.StdOut, multi.StdErr);
	}

	private MultiAdapterEnv CreateMultiAdapterEnv(
		bool isElevated,
		IReadOnlyList<ITargetAdapter> adapters,
		ScopedPaths? existingSysPaths = null,
		ScopedPaths? existingUsrPaths = null) {
		var sysDir = Path.Combine(_tempRoot, "sys-" + Guid.NewGuid().ToString("N")[..8]);
		var usrDir = Path.Combine(_tempRoot, "usr-" + Guid.NewGuid().ToString("N")[..8]);
		var sysPaths = existingSysPaths ?? new ScopedPaths(
			Path.Combine(sysDir, "config.json"),
			sysDir,
			Path.Combine(sysDir, "state.json"),
			Path.Combine(sysDir, "baseline"),
			Path.Combine(sysDir, "catalog"),
			Path.Combine(sysDir, "ca-bundle.pem"));
		var usrPaths = existingUsrPaths ?? new ScopedPaths(
			Path.Combine(usrDir, "config.json"),
			usrDir,
			Path.Combine(usrDir, "state.json"),
			Path.Combine(usrDir, "baseline"),
			Path.Combine(usrDir, "catalog"),
			Path.Combine(usrDir, "ca-bundle.pem"));

		var priv = new FakePrivilegeChecker(isElevated);
		var http = new CountingHttpClient();
		var schedule = new RecordingScheduleEngine();
		var ownership = NoOpFileOwnershipRestorer.Instance;
		var backup = new BaselineBackupManager(ownership);
		var orchestrator = new RevocationOrchestrator(adapters, priv, backup, platformKeyOverride: "windows");
		var services = new AppServices(
			orchestrator,
			new ConfigStore(ownership),
			new StateLedgerStore(ownership),
			new CaBundleEngine(ownership),
			schedule,
			priv,
			(_, _) => http,
			sysPaths,
			usrPaths,
			Path.Combine(_tempRoot, "bin-catalog"),
			"windows");

		var stdout = new StringWriter();
		var stderr = new StringWriter();
		var runner = new CommandRunner(services, stdout, stderr);
		return new MultiAdapterEnv(runner, http, schedule, sysPaths, usrPaths, stdout, stderr);
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed record MultiAdapterEnv(
		CommandRunner Runner,
		CountingHttpClient HttpClient,
		RecordingScheduleEngine Schedule,
		ScopedPaths SystemPaths,
		ScopedPaths UserPaths,
		StringWriter StdOut,
		StringWriter StdErr);

	private sealed record TestEnv(
		CommandRunner Runner,
		InMemoryTargetAdapter Adapter,
		CountingHttpClient HttpClient,
		RecordingScheduleEngine Schedule,
		ScopedPaths SystemPaths,
		ScopedPaths UserPaths,
		StringWriter StdOut,
		StringWriter StdErr);

	private sealed class FakePrivilegeChecker(bool elevated) : IPrivilegeChecker {
		public bool IsElevated() => elevated;
	}

	private sealed class CountingHttpClient : ICatalogHttpClient {
		public int CallCount { get; private set; }

		public Task<byte[]> GetBytesAsync(Uri url, CancellationToken ct) {
			CallCount++;
			return Task.FromException<byte[]>(new InvalidOperationException("Unexpected network call in offline test."));
		}
	}

	private sealed class RecordingScheduleEngine : IScheduleEngine {
		public int RemoveCallCount { get; private set; }
		public ScheduleStatus Install(string executablePath, TargetScope scope) => new(true, "fake", null);
		public ScheduleStatus Remove(TargetScope scope) {
			RemoveCallCount++;
			return new(false, "fake", "removed");
		}

		public ScheduleStatus GetStatus(TargetScope scope) => new(false, "fake", null);
	}

	private sealed class InMemoryTargetAdapter : ITargetAdapter {
		public HashSet<string> Store { get; } = new(StringComparer.OrdinalIgnoreCase);
		public bool FailOnRestore { get; set; }
		public string Id => "os-fake";
		public TargetCategory Category => TargetCategory.Os;
		public string DisplayName => "Fake OS Store";
		public IReadOnlyList<string> SupportedPlatforms => ["windows"];
		public TargetScope SupportedScope => TargetScope.All;
		public TargetMode Mode => TargetMode.Mutating;
		public TrustStoreModel TrustStoreModel => TrustStoreModel.ExplicitDistrust;

		public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) =>
			effectiveScope == TargetScope.User
				? [new TargetInstance(Id, "user", DisplayName, TargetScope.User)]
				: [new TargetInstance(Id, "system", DisplayName, TargetScope.System)];

		public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
			var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, desired);
			return TrustStoreFilter.ComputeDelta(Store, applicable, unsupported, owned, instance);
		}

		public ApplyResult Apply(
			TargetPlan plan,
			IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
			BaselineBackupManager baselineBackup,
			string baselineDir,
			AdapterLedgerEntry owned) {
			foreach (var sha in plan.ToAddSha256) {
				Store.Add(sha);
			}

			foreach (var sha in plan.ToRemoveSha256) {
				Store.Remove(sha);
			}

			return new ApplyResult(plan.Instance, true, plan.ToAddSha256, plan.ToRemoveSha256, []);
		}

		public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
			var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, desired);
			var covered = applicable.Where(a => Store.Contains(a.Metadata.Sha256)).Select(static a => a.Metadata.Sha256).ToList();
			var missing = applicable.Where(a => !Store.Contains(a.Metadata.Sha256)).Select(static a => a.Metadata.Sha256).ToList();
			var status = missing.Count > 0 ? VerifyStatus.Drifted : VerifyStatus.Protected;
			return new VerifyResult(instance, status, covered, missing, []);
		}

		public void Restore(
			TargetInstance instance,
			AdapterLedgerEntry owned,
			BaselineBackupManager baselineBackup,
			string baselineDir,
			bool rawBaseline,
			bool force) {
			if (FailOnRestore) {
				throw new AdapterOperationException("Simulated locked profile during restore.");
			}

			foreach (var sha in owned.OwnedSha256) {
				Store.Remove(sha);
			}
		}
	}

	private sealed class UserFileTargetAdapter(string targetFilePath) : ITargetAdapter {
		public HashSet<string> Store { get; } = new(StringComparer.OrdinalIgnoreCase);
		public string Id => "browser-userfile";
		public TargetCategory Category => TargetCategory.Browser;
		public string DisplayName => "Fake User Profile Store";
		public IReadOnlyList<string> SupportedPlatforms => ["windows"];
		public TargetScope SupportedScope => TargetScope.User;
		public TargetMode Mode => TargetMode.Mutating;
		public TrustStoreModel TrustStoreModel => TrustStoreModel.ExplicitDistrust;

		public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) =>
			effectiveScope == TargetScope.System
				? []
				: [new TargetInstance(Id, "user-profile", DisplayName, TargetScope.User, Path.GetDirectoryName(targetFilePath))];

		public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
			var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, desired);
			return TrustStoreFilter.ComputeDelta(Store, applicable, unsupported, owned, instance);
		}

		public ApplyResult Apply(
			TargetPlan plan,
			IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
			BaselineBackupManager baselineBackup,
			string baselineDir,
			AdapterLedgerEntry owned) {
			_ = baselineBackup.CaptureFirstTouchIfAbsent(baselineDir, Id, targetFilePath, isUserScope: true);
			foreach (var sha in plan.ToAddSha256) {
				Store.Add(sha);
			}

			foreach (var sha in plan.ToRemoveSha256) {
				Store.Remove(sha);
			}

			File.WriteAllText(targetFilePath, "MODIFIED:" + string.Join(',', Store), new UTF8Encoding(false));
			baselineBackup.RecordPostApplyFileHash(baselineDir, targetFilePath, isUserScope: true);
			return new ApplyResult(plan.Instance, true, plan.ToAddSha256, plan.ToRemoveSha256, []);
		}

		public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
			var (applicable, _) = TrustStoreFilter.Filter(TrustStoreModel, desired);
			var covered = applicable.Where(a => Store.Contains(a.Metadata.Sha256)).Select(static a => a.Metadata.Sha256).ToList();
			var missing = applicable.Where(a => !Store.Contains(a.Metadata.Sha256)).Select(static a => a.Metadata.Sha256).ToList();
			return new VerifyResult(instance, missing.Count > 0 ? VerifyStatus.Drifted : VerifyStatus.Protected, covered, missing, []);
		}

		public void Restore(
			TargetInstance instance,
			AdapterLedgerEntry owned,
			BaselineBackupManager baselineBackup,
			string baselineDir,
			bool rawBaseline,
			bool force) {
			if (rawBaseline) {
				var manifest = BaselineBackupManager.LoadManifest(baselineDir);
				if (manifest.Files.TryGetValue(Path.GetFullPath(targetFilePath), out var rec)) {
					baselineBackup.RestoreRawBaselineFile(rec, baselineDir, force, isUserScope: true);
				}

				Store.Clear();
				return;
			}

			foreach (var sha in owned.OwnedSha256) {
				Store.Remove(sha);
			}
		}
	}
}