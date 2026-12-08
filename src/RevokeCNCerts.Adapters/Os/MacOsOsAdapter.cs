using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Darwin;

namespace RevokeCNCerts.Adapters.Os;

public sealed class MacOsOsAdapter(MacOsTrustEngine engine) : ITargetAdapter {
	public const string AdapterId = "os-macos";
	public const string AdminTrustInstanceId = "SystemAdminTrust";

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.Os;
	public string DisplayName => "macOS Admin Trust Settings (System.keychain)";
	public IReadOnlyList<string> SupportedPlatforms => ["macos"];
	public TargetScope SupportedScope => TargetScope.System;
	public TargetMode Mode => TargetMode.Mutating;
	public TrustStoreModel TrustStoreModel => TrustStoreModel.ExplicitDistrust;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) =>
		effectiveScope == TargetScope.User
			? []
			: [new TargetInstance(Id, AdminTrustInstanceId, DisplayName, TargetScope.System, "/Library/Keychains/System.keychain")];

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
		var deniedHashes = engine.ListDeniedCertHashes();
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, desired);
		var blockedSha256 = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

		foreach (var item in applicable) {
			if (deniedHashes.Contains(item.Metadata.Sha1) || deniedHashes.Contains(item.Metadata.Sha256)) {
				blockedSha256.Add(item.Metadata.Sha256);
			}
		}

		return TrustStoreFilter.ComputeDelta(blockedSha256, applicable, unsupported, owned, instance);
	}

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) {
		var added = new List<string>(plan.ToAddSha256.Count);
		var archived = new List<ArchivedCert>(plan.ToAddSha256.Count);

		try {
			foreach (var sha in plan.ToAddSha256) {
				if (entriesBySha256.TryGetValue(sha, out var entry)) {
					engine.AddDeniedCertificate(entry.Certificate.RawDer);
					added.Add(sha);
					archived.Add(new ArchivedCert(entry.Metadata.Id, sha, entry.Certificate.Base64Der));
				}
			}
		}
		catch {
			foreach (var cert in archived) {
				try {
					engine.RemoveDeniedCertificate(Convert.FromBase64String(cert.Base64Der));
				}
				catch (AdapterOperationException) {
					// Best-effort rollback without masking original error.
				}
			}

			throw;
		}

		var archivedBySha = owned.ArchivedCerts.ToDictionary(static a => a.Sha256, StringComparer.OrdinalIgnoreCase);
		var removed = new List<string>(plan.ToRemoveSha256.Count);
		foreach (var sha in plan.ToRemoveSha256) {
			if (archivedBySha.TryGetValue(sha, out var cert)) {
				engine.RemoveDeniedCertificate(Convert.FromBase64String(cert.Base64Der));
				removed.Add(sha);
			}
		}

		return new ApplyResult(plan.Instance, true, added, removed, archived);
	}

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var deniedHashes = engine.ListDeniedCertHashes();
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, desired);
		var covered = new List<string>();
		var missing = new List<string>();

		foreach (var item in applicable) {
			if (deniedHashes.Contains(item.Metadata.Sha1) || deniedHashes.Contains(item.Metadata.Sha256)) {
				covered.Add(item.Metadata.Sha256);
			}
			else {
				missing.Add(item.Metadata.Sha256);
			}
		}

		var unsupportedShas = unsupported.Select(static x => x.Metadata.Sha256).ToList();
		var status = missing.Count > 0 ? VerifyStatus.Drifted : VerifyStatus.Protected;
		return new VerifyResult(instance, status, covered, missing, unsupportedShas);
	}

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		var archivedBySha = owned.ArchivedCerts.ToDictionary(static a => a.Sha256, StringComparer.OrdinalIgnoreCase);
		foreach (var sha in owned.OwnedSha256) {
			if (archivedBySha.TryGetValue(sha, out var cert)) {
				engine.RemoveDeniedCertificate(Convert.FromBase64String(cert.Base64Der));
			}
		}
	}
}