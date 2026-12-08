using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Darwin;

namespace RevokeCNCerts.Adapters.Browsers;

public sealed class SafariAdapter(MacOsTrustEngine macOsTrustEngine) : ITargetAdapter {
	public const string AdapterId = "browser-safari";

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.Browser;
	public string DisplayName => "Safari (macOS System Trust Settings)";
	public IReadOnlyList<string> SupportedPlatforms => ["macos"];
	public TargetScope SupportedScope => TargetScope.System;
	public TargetMode Mode => TargetMode.VerifyOnly;
	public TrustStoreModel TrustStoreModel => TrustStoreModel.ExplicitDistrust;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) =>
		effectiveScope == TargetScope.User
			? []
			: [new TargetInstance(Id, "safari-system", DisplayName, TargetScope.System)];

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		var denied = macOsTrustEngine.ListDeniedCertHashes();
		var blocked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		foreach (var item in tlsDesired) {
			if (denied.Contains(item.Metadata.Sha1) || denied.Contains(item.Metadata.Sha256)) {
				blocked.Add(item.Metadata.Sha256);
			}
		}

		return TrustStoreFilter.ComputeDelta(
			blocked,
			tlsDesired,
			[],
			owned,
			instance,
			notes: "Safari inherits macOS System Admin Trust Settings.");
	}

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) =>
		new(plan.Instance, true, [], [], [], Notes: "VerifyOnly: Safari inherits macOS Admin Trust Settings.");

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		var denied = macOsTrustEngine.ListDeniedCertHashes();
		var covered = new List<string>();
		var missing = new List<string>();

		foreach (var item in tlsDesired) {
			if (denied.Contains(item.Metadata.Sha1) || denied.Contains(item.Metadata.Sha256)) {
				covered.Add(item.Metadata.Sha256);
			}
			else {
				missing.Add(item.Metadata.Sha256);
			}
		}

		var status = missing.Count > 0 ? VerifyStatus.Drifted : VerifyStatus.Inherited;
		var reason = status == VerifyStatus.Inherited
			? "Protected via macOS System Admin Trust Settings inheritance."
			: "Safari inherits macOS System Admin Trust Settings; run apply for os-macos.";
		return new VerifyResult(instance, status, covered, missing, [], reason);
	}

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		// VerifyOnly adapter; restored via os-macos.
	}
}