using System.Security.Cryptography;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Jvm;

namespace RevokeCNCerts.Adapters.Runtimes;

internal static class JvmAdapterOperations {
	public static TargetPlan Plan(
		JvmCacertsEngine jvmEngine,
		Dictionary<string, string?> keytoolByCacerts,
		TargetInstance instance,
		IReadOnlyList<LoadedCertEntry> desired,
		AdapterLedgerEntry owned,
		string storeLabel,
		string readErrorPrefix) {
		var cacertsPath = instance.Location ?? instance.InstanceId;
		var tlsDesired = FilterTlsEntries(desired);
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel.PositiveTrustOnly, tlsDesired);

		if (!TryListCerts(jvmEngine, keytoolByCacerts, cacertsPath, readErrorPrefix, out var currentCerts, out var errorReason)) {
			return new TargetPlan(
				instance,
				[],
				[],
				[],
				[.. tlsDesired.Select(static e => e.Metadata.Sha256)],
				Notes: errorReason);
		}

		var presentShas = new HashSet<string>(currentCerts.Select(static c => c.Sha256), StringComparer.OrdinalIgnoreCase);
		var blockedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		foreach (var item in applicable) {
			if (!presentShas.Contains(item.Metadata.Sha256)) {
				blockedSet.Add(item.Metadata.Sha256);
			}
		}

		foreach (var ownedSha in owned.OwnedSha256) {
			if (!presentShas.Contains(ownedSha)) {
				blockedSet.Add(ownedSha);
			}
		}

		var note = unsupported.Count > 0
			? $"PositiveTrustOnly: {unsupported.Count} non-root TLS entries cannot be expressed in {storeLabel}."
			: null;

		return TrustStoreFilter.ComputeDelta(blockedSet, applicable, unsupported, owned, instance, note);
	}

	public static ApplyResult Apply(
		JvmCacertsEngine jvmEngine,
		Dictionary<string, string?> keytoolByCacerts,
		string adapterId,
		TargetPlan plan,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) {
		var cacertsPath = plan.Instance.Location ?? plan.Instance.InstanceId;
		var isUserScope = plan.Instance.Scope == TargetScope.User;
		var removeSet = new HashSet<string>(plan.ToAddSha256, StringComparer.OrdinalIgnoreCase);

		var restoreCerts = new List<ArchivedCert>();
		if (plan.ToRemoveSha256.Count > 0) {
			var archivedBySha = new Dictionary<string, ArchivedCert>(StringComparer.OrdinalIgnoreCase);
			foreach (var arch in owned.ArchivedCerts) {
				archivedBySha[arch.Sha256] = arch;
			}

			foreach (var sha in plan.ToRemoveSha256) {
				if (archivedBySha.TryGetValue(sha, out var arch)) {
					restoreCerts.Add(arch);
				}
			}
		}

		keytoolByCacerts.TryGetValue(cacertsPath, out var keytoolPath);
		var outcome = jvmEngine.ApplyChanges(
			cacertsPath,
			removeSet,
			restoreCerts,
			baselineBackup,
			baselineDir,
			adapterId,
			isUserScope,
			keytoolPathOverride: keytoolPath);

		return new ApplyResult(plan.Instance, true, outcome.RemovedSha256, outcome.RestoredSha256, outcome.NewlyArchived);
	}

	public static VerifyResult Verify(
		JvmCacertsEngine jvmEngine,
		Dictionary<string, string?> keytoolByCacerts,
		TargetInstance instance,
		IReadOnlyList<LoadedCertEntry> desired,
		string storeLabel,
		string readErrorPrefix) {
		var cacertsPath = instance.Location ?? instance.InstanceId;
		var tlsDesired = FilterTlsEntries(desired);
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel.PositiveTrustOnly, tlsDesired);

		if (!TryListCerts(jvmEngine, keytoolByCacerts, cacertsPath, readErrorPrefix, out var currentCerts, out var errorReason)) {
			return new VerifyResult(
				instance,
				VerifyStatus.Unsupported,
				[],
				[],
				[.. tlsDesired.Select(static e => e.Metadata.Sha256)],
				Reason: errorReason);
		}

		var presentShas = new HashSet<string>(currentCerts.Select(static c => c.Sha256), StringComparer.OrdinalIgnoreCase);
		var covered = new List<string>(applicable.Count);
		var missing = new List<string>();
		foreach (var item in applicable) {
			if (presentShas.Contains(item.Metadata.Sha256)) {
				missing.Add(item.Metadata.Sha256);
			}
			else {
				covered.Add(item.Metadata.Sha256);
			}
		}

		var unsupportedShas = unsupported.Select(static u => u.Metadata.Sha256).ToList();
		VerifyStatus status;
		string? reason = null;
		if (missing.Count > 0) {
			status = VerifyStatus.Drifted;
			reason = $"{missing.Count} revoked root CA(s) are still present in {storeLabel}.";
		}
		else if (unsupportedShas.Count > 0) {
			status = VerifyStatus.PartiallyProtected;
			reason = $"All targeted root CAs are absent from {storeLabel}; {unsupportedShas.Count} non-root TLS entries are unsupported by PositiveTrustOnly cacerts.";
		}
		else {
			status = VerifyStatus.Protected;
		}

		return new VerifyResult(instance, status, covered, missing, unsupportedShas, reason);
	}

	public static void Restore(
		JvmCacertsEngine jvmEngine,
		Dictionary<string, string?> keytoolByCacerts,
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		var cacertsPath = instance.Location ?? instance.InstanceId;
		keytoolByCacerts.TryGetValue(cacertsPath, out var keytoolPath);
		jvmEngine.Restore(
			cacertsPath,
			owned,
			baselineBackup,
			baselineDir,
			rawBaseline,
			force,
			isUserScope: instance.Scope == TargetScope.User,
			keytoolPathOverride: keytoolPath);
	}

	private static bool TryListCerts(
		JvmCacertsEngine jvmEngine,
		Dictionary<string, string?> keytoolByCacerts,
		string cacertsPath,
		string readErrorPrefix,
		out IReadOnlyList<JvmTrustedCert> certs,
		out string? errorReason) {
		keytoolByCacerts.TryGetValue(cacertsPath, out var keytoolPath);
		try {
			certs = jvmEngine.ListTrustedCerts(cacertsPath, keytoolPathOverride: keytoolPath);
			errorReason = null;
			return true;
		}
		catch (AdapterOperationException ex) {
			certs = [];
			errorReason = ex.Message;
			return false;
		}
		catch (UnauthorizedAccessException ex) {
			certs = [];
			errorReason = $"Access denied reading {readErrorPrefix} '{cacertsPath}': {ex.Message}";
			return false;
		}
		catch (IOException ex) {
			certs = [];
			errorReason = $"I/O error reading {readErrorPrefix} '{cacertsPath}': {ex.Message}";
			return false;
		}
		catch (CryptographicException ex) {
			certs = [];
			errorReason = $"Cryptographic error reading {readErrorPrefix} '{cacertsPath}': {ex.Message}";
			return false;
		}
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
