using RevokeCNCerts.Adapters.Browsers;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Nss;

namespace RevokeCNCerts.Adapters.Apps;

public sealed class ThunderbirdAdapter(
	NssEngine nssEngine,
	IReadOnlyList<string>? profileRootsOverride = null) : ITargetAdapter {
	public const string AdapterId = "app-thunderbird";

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.App;
	public string DisplayName => "Mozilla Thunderbird (NSS cert9.db)";
	public IReadOnlyList<string> SupportedPlatforms => ["all"];
	public TargetScope SupportedScope => TargetScope.User;
	public TargetMode Mode => TargetMode.Mutating;
	public TrustStoreModel TrustStoreModel => TrustStoreModel.ExplicitDistrust;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) {
		if (effectiveScope == TargetScope.System) {
			return [];
		}

		var roots = profileRootsOverride ?? ThunderbirdProfileLocator.GetDefaultRoots();
		var profiles = ThunderbirdProfileLocator.DiscoverProfiles(roots);
		var instances = new List<TargetInstance>(profiles.Count);
		foreach (var p in profiles) {
			instances.Add(new TargetInstance(Id, p.ProfileDir, p.DisplayName, TargetScope.User, p.ProfileDir));
		}

		return instances;
	}

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) =>
		NssAdapterOperations.Plan(
			instance,
			desired,
			owned,
			primaryPasswordPlanNote: "PrimaryPasswordLocked: Thunderbird profile skipped because a Primary Password is set.");

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) =>
		NssAdapterOperations.Apply(
			nssEngine,
			Id,
			plan,
			entriesBySha256,
			baselineBackup,
			baselineDir,
			owned,
			missingOrCorruptMessage: "Thunderbird NSS profile is missing or corrupt.");

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) =>
		NssAdapterOperations.Verify(
			instance,
			desired,
			primaryPasswordVerifyReason: "PrimaryPasswordLocked: unlock or remove Thunderbird Primary Password to manage distrust rules.");

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) =>
		NssAdapterOperations.Restore(nssEngine, instance, owned, baselineBackup, baselineDir, rawBaseline, force);
}
