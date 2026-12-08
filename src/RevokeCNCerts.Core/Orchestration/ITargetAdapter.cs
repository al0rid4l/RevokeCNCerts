using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;

namespace RevokeCNCerts.Core.Orchestration;

public sealed class AdapterOperationException : Exception {
	public AdapterOperationException() { }

	public AdapterOperationException(string message) : base(message) { }

	public AdapterOperationException(string message, Exception innerException) : base(message, innerException) { }
}

public interface ITargetAdapter {
	string Id { get; }
	TargetCategory Category { get; }
	string DisplayName { get; }
	IReadOnlyList<string> SupportedPlatforms { get; }
	TargetScope SupportedScope { get; }
	TargetMode Mode { get; }
	TrustStoreModel TrustStoreModel { get; }

	IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope);

	TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned);

	ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned);

	VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired);

	void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force);
}

public static class TrustStoreFilter {
	public static (IReadOnlyList<LoadedCertEntry> Applicable, IReadOnlyList<LoadedCertEntry> Unsupported) Filter(
		TrustStoreModel model,
		IReadOnlyList<LoadedCertEntry> desired) {
		if (model == TrustStoreModel.ExplicitDistrust) {
			return (desired, []);
		}

		var applicable = new List<LoadedCertEntry>();
		var unsupported = new List<LoadedCertEntry>();
		foreach (var item in desired) {
			if (item.Metadata.Category is CertCategory.RootCa or CertCategory.LocalCa) {
				applicable.Add(item);
			}
			else {
				unsupported.Add(item);
			}
		}

		return (applicable, unsupported);
	}

	public static TargetPlan ComputeDelta(
		IReadOnlySet<string> currentlyBlockedSha256,
		IReadOnlyList<LoadedCertEntry> applicable,
		IReadOnlyList<LoadedCertEntry> unsupported,
		AdapterLedgerEntry owned,
		TargetInstance instance,
		string? notes = null) {
		var desiredSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		var toAdd = new List<string>();
		var satisfied = new List<string>();

		foreach (var item in applicable) {
			var sha = item.Metadata.Sha256;
			desiredSet.Add(sha);
			if (currentlyBlockedSha256.Contains(sha)) {
				satisfied.Add(sha);
			}
			else {
				toAdd.Add(sha);
			}
		}

		var toRemove = new List<string>();
		foreach (var ownedSha in owned.OwnedSha256) {
			if (!desiredSet.Contains(ownedSha)) {
				toRemove.Add(ownedSha);
			}
		}

		var unsupportedShas = new List<string>(unsupported.Count);
		foreach (var item in unsupported) {
			unsupportedShas.Add(item.Metadata.Sha256);
		}

		return new TargetPlan(instance, toAdd, toRemove, satisfied, unsupportedShas, notes);
	}
}