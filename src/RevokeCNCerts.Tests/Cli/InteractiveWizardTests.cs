using RevokeCNCerts.Cli.Commands;
using RevokeCNCerts.Cli.Composition;
using RevokeCNCerts.Cli.Ui;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Engines.Schedule;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Cli;

public sealed class InteractiveWizardTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_WizTests_" + Guid.NewGuid().ToString("N"));
	private readonly string _catalogDir;

	public InteractiveWizardTests() {
		Directory.CreateDirectory(_tempRoot);
		var root = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var entry = EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		_catalogDir = Path.Combine(_tempRoot, "catalog");
		EphemeralCertFactory.WriteValidCatalogDirectory(_catalogDir, serial: 1, [(entry, root)]);
	}

	[Fact]
	public void SelectionModelConvertsToSparseDesiredPolicyKeepingOnlyNonDefaultOverrides() {
		var model = new WizardSelectionModel {
			Preset = "balanced",
			IncludeHkMo = true,
			IncludeLocalCa = false,
			CodeSigning = CodeSigningMode.Intrusive,
			IncludeExpired = false
		};

		var policy = model.ToDesiredPolicy();
		Assert.Equal("balanced", policy.Preset);
		Assert.True(policy.IncludeHkMo);
		Assert.Null(policy.IncludeLocalCa);
		Assert.Null(policy.IncludeGlobalMalicious);
		Assert.Null(policy.CodeSigning);
		Assert.Null(policy.IncludeExpired);

		var strictDefault = WizardSelectionModel.ForPreset("strict").ToDesiredPolicy();
		Assert.Equal("strict", strictDefault.Preset);
		Assert.Null(strictDefault.IncludeHkMo);
		Assert.Null(strictDefault.IncludeLocalCa);
		Assert.Null(strictDefault.CodeSigning);
	}

	[Fact]
	public void CancelingAtConfirmationExitsZeroWithZeroApplyCalls() {
		var (wizard, adapter, schedule) = CreateWizard(isElevated: true);
		var exitCode = wizard.RunWithPrompt(
			new WizardOptions { CatalogPath = _catalogDir, Scope = TargetScope.System },
			static _ => new WizardPromptResult(Confirmed: false, InstallSchedule: false, Selection: new WizardSelectionModel()));

		Assert.Equal(ExitCodes.Ok, exitCode);
		Assert.Equal(0, adapter.ApplyCalls);
		Assert.Equal(0, schedule.InstallCalls);
	}

	[Fact]
	public void AcceptingConfirmationRunsApplyAndOptionalScheduleInstall() {
		var (wizard, adapter, schedule) = CreateWizard(isElevated: true);
		var exitCode = wizard.RunWithPrompt(
			new WizardOptions { CatalogPath = _catalogDir, Scope = TargetScope.System },
			static _ => new WizardPromptResult(
				Confirmed: true,
				InstallSchedule: true,
				Selection: new WizardSelectionModel { Preset = "balanced", IncludeHkMo = true }));

		Assert.Equal(ExitCodes.Ok, exitCode);
		Assert.Equal(1, adapter.ApplyCalls);
		Assert.Equal(1, schedule.InstallCalls);
	}

	private (InteractiveWizard Wizard, TrackingAdapter Adapter, TrackingSchedule Schedule) CreateWizard(bool isElevated) {
		var sysDir = Path.Combine(_tempRoot, "sys");
		var usrDir = Path.Combine(_tempRoot, "usr");
		var sysPaths = new ScopedPaths(
			Path.Combine(sysDir, "config.json"),
			sysDir,
			Path.Combine(sysDir, "state.json"),
			Path.Combine(sysDir, "baseline"),
			Path.Combine(sysDir, "catalog"),
			Path.Combine(sysDir, "ca-bundle.pem"));
		var usrPaths = new ScopedPaths(
			Path.Combine(usrDir, "config.json"),
			usrDir,
			Path.Combine(usrDir, "state.json"),
			Path.Combine(usrDir, "baseline"),
			Path.Combine(usrDir, "catalog"),
			Path.Combine(usrDir, "ca-bundle.pem"));

		var adapter = new TrackingAdapter();
		var priv = new FakePriv(isElevated);
		var schedule = new TrackingSchedule();
		var ownership = NoOpFileOwnershipRestorer.Instance;
		var backup = new BaselineBackupManager(ownership);
		var orch = new RevocationOrchestrator([adapter], priv, backup, platformKeyOverride: "windows");
		var services = new AppServices(
			orch,
			new ConfigStore(ownership),
			new StateLedgerStore(ownership),
			new CaBundleEngine(ownership),
			schedule,
			priv,
			static (_, _) => throw new InvalidOperationException(),
			sysPaths,
			usrPaths,
			Path.Combine(_tempRoot, "bin-catalog"),
			"windows");
		var runner = new CommandRunner(services, new StringWriter(), new StringWriter());
		return (new InteractiveWizard(runner), adapter, schedule);
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed class FakePriv(bool elevated) : IPrivilegeChecker {
		public bool IsElevated() => elevated;
	}

	private sealed class TrackingSchedule : IScheduleEngine {
		public int InstallCalls { get; private set; }
		public ScheduleStatus Install(string executablePath, TargetScope scope) {
			InstallCalls++;
			return new(true, "fake", null);
		}

		public ScheduleStatus Remove(TargetScope scope) => new(false, "fake", null);
		public ScheduleStatus GetStatus(TargetScope scope) => new(false, "fake", null);
	}

	private sealed class TrackingAdapter : ITargetAdapter {
		public int ApplyCalls { get; private set; }
		public string Id => "os-track";
		public TargetCategory Category => TargetCategory.Os;
		public string DisplayName => "Tracked OS Store";
		public IReadOnlyList<string> SupportedPlatforms => ["windows"];
		public TargetScope SupportedScope => TargetScope.System;
		public TargetMode Mode => TargetMode.Mutating;
		public TrustStoreModel TrustStoreModel => TrustStoreModel.ExplicitDistrust;

		public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) =>
			[new TargetInstance(Id, "sys", DisplayName, TargetScope.System)];

		public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) =>
			new(instance, [.. desired.Select(static d => d.Metadata.Sha256)], [], [], []);

		public ApplyResult Apply(
			TargetPlan plan,
			IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
			BaselineBackupManager baselineBackup,
			string baselineDir,
			AdapterLedgerEntry owned) {
			ApplyCalls++;
			return new ApplyResult(plan.Instance, true, plan.ToAddSha256, [], []);
		}

		public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) =>
			new(instance, VerifyStatus.Protected, [.. desired.Select(static d => d.Metadata.Sha256)], [], []);

		public void Restore(TargetInstance instance, AdapterLedgerEntry owned, BaselineBackupManager baselineBackup, string baselineDir, bool rawBaseline, bool force) { }
	}
}