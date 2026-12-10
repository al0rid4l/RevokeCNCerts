using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Nss;

namespace RevokeCNCerts.Adapters.Browsers;

internal static class NssAdapterOperations {
	public static TargetPlan Plan(
		TargetInstance instance,
		IReadOnlyList<LoadedCertEntry> desired,
		AdapterLedgerEntry owned,
		string? primaryPasswordPlanNote = null) {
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
				Notes: primaryPasswordPlanNote ?? state.Reason);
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

	public static ApplyResult Apply(
		NssEngine nssEngine,
		string adapterId,
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned,
		string missingOrCorruptMessage) {
		var profileDir = plan.Instance.Location ?? plan.Instance.InstanceId;
		var state = NssEngine.ReadDistrustedCerts(profileDir);
		if (state.KeyStatus == NssKeyStatus.PrimaryPasswordLocked) {
			return new ApplyResult(plan.Instance, true, [], [], [], Notes: "Skipped: PrimaryPasswordLocked");
		}

		if (state.KeyStatus != NssKeyStatus.Unlocked) {
			return new ApplyResult(plan.Instance, false, [], [], [], ErrorMessage: state.Reason ?? missingOrCorruptMessage);
		}

		var toAdd = new List<LoadedCertEntry>(plan.ToAddSha256.Count);
		foreach (var sha in plan.ToAddSha256) {
			if (entriesBySha256.TryGetValue(sha, out var entry) && entry.Metadata.Category != CertCategory.CodeSigning) {
				toAdd.Add(entry);
			}
		}

		var outcome = nssEngine.ApplyDistrust(profileDir, toAdd, plan.ToRemoveSha256, baselineBackup, baselineDir, adapterId, isUserScope: true, owned.ArchivedCerts);
		return new ApplyResult(plan.Instance, true, outcome.AddedSha256, plan.ToRemoveSha256, outcome.ArchivedCerts);
	}

	public static VerifyResult Verify(
		TargetInstance instance,
		IReadOnlyList<LoadedCertEntry> desired,
		string primaryPasswordVerifyReason) {
		var tlsDesired = FilterTlsEntries(desired);
		var profileDir = instance.Location ?? instance.InstanceId;
		var state = NssEngine.ReadDistrustedCerts(profileDir);

		if (state.KeyStatus != NssKeyStatus.Unlocked) {
			var reason = state.KeyStatus == NssKeyStatus.PrimaryPasswordLocked
				? primaryPasswordVerifyReason
				: state.Reason;
			return new VerifyResult(
				instance,
				VerifyStatus.Unsupported,
				[],
				[],
				[.. tlsDesired.Select(static x => x.Metadata.Sha256)],
				Reason: reason);
		}

		var covered = new List<string>(tlsDesired.Count);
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

	public static void Restore(
		NssEngine nssEngine,
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		var profileDir = instance.Location ?? instance.InstanceId;
		nssEngine.Restore(profileDir, owned, baselineBackup, baselineDir, rawBaseline, force, isUserScope: true);
	}

	private static List<LoadedCertEntry> FilterTlsEntries(IReadOnlyList<LoadedCertEntry> desired) {
		var result = new List<LoadedCertEntry>(desired.Count);
		foreach (var entry in desired) {
			if (entry.Metadata.Category != CertCategory.CodeSigning) {
				result.Add(entry);
			}
		}

		return result;
	}
}
