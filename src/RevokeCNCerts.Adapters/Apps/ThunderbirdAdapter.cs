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

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
		var tlsDesired = FilterTlsEntries(desired);
		var profileDir = instance.Location ?? instance.InstanceId;
		var state = NssEngine.ReadDistrustedCerts(profileDir);

		if (state.KeyStatus == NssKeyStatus.PrimaryPasswordLocked) {
			return new TargetPlan(
				instance,
				[],
				[],
				[],
				[.. tlsDesired.Select(static x => x.Metadata.Sha256)],
				Notes: "PrimaryPasswordLocked: Thunderbird profile skipped because a Primary Password is set.");
		}

		if (state.KeyStatus != NssKeyStatus.Unlocked) {
			return new TargetPlan(
				instance,
				[],
				[],
				[],
				[.. tlsDesired.Select(static x => x.Metadata.Sha256)],
				Notes: state.Reason);
		}

		return TrustStoreFilter.ComputeDelta(state.DistrustedSha256, tlsDesired, [], owned, instance);
	}

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) {
		var profileDir = plan.Instance.Location ?? plan.Instance.InstanceId;
		var state = NssEngine.ReadDistrustedCerts(profileDir);
		if (state.KeyStatus == NssKeyStatus.PrimaryPasswordLocked) {
			return new ApplyResult(plan.Instance, true, [], [], [], Notes: "Skipped: PrimaryPasswordLocked");
		}

		if (state.KeyStatus != NssKeyStatus.Unlocked) {
			return new ApplyResult(plan.Instance, false, [], [], [], ErrorMessage: state.Reason ?? "Thunderbird NSS profile is missing or corrupt.");
		}

		var toAdd = new List<LoadedCertEntry>(plan.ToAddSha256.Count);
		foreach (var sha in plan.ToAddSha256) {
			if (entriesBySha256.TryGetValue(sha, out var entry) && entry.Metadata.Category != CertCategory.CodeSigning) {
				toAdd.Add(entry);
			}
		}

		var outcome = nssEngine.ApplyDistrust(profileDir, toAdd, plan.ToRemoveSha256, baselineBackup, baselineDir, Id, isUserScope: true, owned.ArchivedCerts);
		return new ApplyResult(plan.Instance, true, outcome.AddedSha256, plan.ToRemoveSha256, outcome.ArchivedCerts);
	}

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var tlsDesired = FilterTlsEntries(desired);
		var profileDir = instance.Location ?? instance.InstanceId;
		var state = NssEngine.ReadDistrustedCerts(profileDir);

		if (state.KeyStatus == NssKeyStatus.PrimaryPasswordLocked) {
			return new VerifyResult(
				instance,
				VerifyStatus.Unsupported,
				[],
				[],
				[.. tlsDesired.Select(static x => x.Metadata.Sha256)],
				Reason: "PrimaryPasswordLocked: unlock or remove Thunderbird Primary Password to manage distrust rules.");
		}

		if (state.KeyStatus != NssKeyStatus.Unlocked) {
			return new VerifyResult(
				instance,
				VerifyStatus.Unsupported,
				[],
				[],
				[.. tlsDesired.Select(static x => x.Metadata.Sha256)],
				Reason: state.Reason);
		}

		var covered = new List<string>();
		var missing = new List<string>();
		foreach (var item in tlsDesired) {
			if (state.DistrustedSha256.Contains(item.Metadata.Sha256)) {
				covered.Add(item.Metadata.Sha256);
			}
			else {
				missing.Add(item.Metadata.Sha256);
			}
		}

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
		var profileDir = instance.Location ?? instance.InstanceId;
		nssEngine.Restore(profileDir, owned, baselineBackup, baselineDir, rawBaseline, force, isUserScope: true);
	}

	private static List<LoadedCertEntry> FilterTlsEntries(IReadOnlyList<LoadedCertEntry> desired) =>
		[.. desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning)];
}
