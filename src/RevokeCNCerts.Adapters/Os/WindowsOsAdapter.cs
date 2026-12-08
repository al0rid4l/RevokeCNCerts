using System.Security.Cryptography.X509Certificates;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Windows;

namespace RevokeCNCerts.Adapters.Os;

public sealed class WindowsOsAdapter(WindowsStoreEngine engine) : ITargetAdapter {
	public const string AdapterId = "os-windows";
	public const string LocalMachineInstanceId = "LocalMachine";
	public const string CurrentUserInstanceId = "CurrentUser";

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.Os;
	public string DisplayName => "Windows Certificate Store (Disallowed)";
	public IReadOnlyList<string> SupportedPlatforms => ["windows"];
	public TargetScope SupportedScope => TargetScope.All;
	public TargetMode Mode => TargetMode.Mutating;
	public TrustStoreModel TrustStoreModel => TrustStoreModel.ExplicitDistrust;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) =>
		effectiveScope == TargetScope.User
			? [new TargetInstance(Id, CurrentUserInstanceId, "Windows CurrentUser\\Disallowed", TargetScope.User)]
			: [new TargetInstance(Id, LocalMachineInstanceId, "Windows LocalMachine\\Disallowed", TargetScope.System)];

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
		var location = ResolveLocation(instance);
		var current = engine.ListDisallowed(location);
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, desired);
		return TrustStoreFilter.ComputeDelta(current, applicable, unsupported, owned, instance);
	}

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) {
		var location = ResolveLocation(plan.Instance);
		var toAddBytes = new List<byte[]>(plan.ToAddSha256.Count);
		var codeSigningEntries = new List<LoadedCertEntry>();

		foreach (var sha in plan.ToAddSha256) {
			if (entriesBySha256.TryGetValue(sha, out var entry)) {
				toAddBytes.Add(entry.Certificate.RawDer);
				if (entry.Metadata.Category == CertCategory.CodeSigning) {
					codeSigningEntries.Add(entry);
				}
			}
		}

		var added = new List<string>(toAddBytes.Count);
		try {
			foreach (var der in toAddBytes) {
				var addedOne = engine.AddDisallowed(location, [der]);
				added.AddRange(addedOne);
			}

			if (codeSigningEntries.Count > 0) {
				engine.ApplyCodeSigningPolicy(codeSigningEntries);
			}
		}
		catch {
			if (added.Count > 0) {
				_ = engine.RemoveDisallowed(location, added);
			}

			throw;
		}

		var removed = engine.RemoveDisallowed(location, plan.ToRemoveSha256);
		if (removed.Count > 0) {
			engine.RemoveCodeSigningPolicy(removed);
		}

		return new ApplyResult(plan.Instance, true, added, removed, []);
	}

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, desired);
		var location = ResolveLocation(instance);
		var primary = engine.ListDisallowed(location);
		IReadOnlySet<string>? userFallback = location == StoreLocation.LocalMachine
			? engine.ListDisallowed(StoreLocation.CurrentUser)
			: null;

		var covered = new List<string>();
		var missing = new List<string>();
		var usedUserFallback = false;

		foreach (var item in applicable) {
			var sha = item.Metadata.Sha256;
			if (primary.Contains(sha)) {
				covered.Add(sha);
			}
			else if (userFallback is not null && userFallback.Contains(sha)) {
				covered.Add(sha);
				usedUserFallback = true;
			}
			else {
				missing.Add(sha);
			}
		}

		var unsupportedShas = unsupported.Select(static x => x.Metadata.Sha256).ToList();
		var status = missing.Count > 0 ? VerifyStatus.Drifted : VerifyStatus.Protected;
		var reason = usedUserFallback && status == VerifyStatus.Protected
			? "Protected for current user via CurrentUser\\Disallowed (LocalMachine\\Disallowed not populated)."
			: null;

		return new VerifyResult(instance, status, covered, missing, unsupportedShas, reason);
	}

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		var location = ResolveLocation(instance);
		_ = engine.RemoveDisallowed(location, owned.OwnedSha256);
		engine.RemoveCodeSigningPolicy(owned.OwnedSha256);
	}

	private static StoreLocation ResolveLocation(TargetInstance instance) =>
		string.Equals(instance.InstanceId, CurrentUserInstanceId, StringComparison.OrdinalIgnoreCase)
			? StoreLocation.CurrentUser
			: StoreLocation.LocalMachine;
}