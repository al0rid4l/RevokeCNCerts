using System.Text;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Engines.EnvVars;

namespace RevokeCNCerts.Adapters.Runtimes;

internal static class RuntimeEnvAdapterHelper {
	public static List<LoadedCertEntry> FilterTlsEntries(IReadOnlyList<LoadedCertEntry> desired) {
		var result = new List<LoadedCertEntry>(desired.Count);
		foreach (var entry in desired) {
			if (entry.Metadata.Category != CertCategory.CodeSigning) {
				result.Add(entry);
			}
		}

		return result;
	}

	public static HashSet<string> ProbeBundleBlockedSet(
		string bundlePath,
		IReadOnlyList<LoadedCertEntry> applicable,
		AdapterLedgerEntry owned) {
		var probeSet = new HashSet<string>(applicable.Count + owned.OwnedSha256.Count, StringComparer.OrdinalIgnoreCase);
		foreach (var item in applicable) {
			probeSet.Add(item.Metadata.Sha256);
		}

		foreach (var ownedSha in owned.OwnedSha256) {
			probeSet.Add(ownedSha);
		}

		var blocked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		var inspection = CaBundleEngine.InspectBundle(bundlePath, probeSet);
		if (!inspection.IsValid) {
			return blocked;
		}

		var stillPresent = new HashSet<string>(inspection.PresentRevokedSha256, StringComparer.OrdinalIgnoreCase);
		foreach (var sha in probeSet) {
			if (!stillPresent.Contains(sha)) {
				blocked.Add(sha);
			}
		}

		return blocked;
	}

	public static HashSet<string> BuildDesiredRevokedSet(TargetPlan plan) {
		var desiredRevoked = new HashSet<string>(plan.AlreadySatisfiedSha256, StringComparer.OrdinalIgnoreCase);
		foreach (var sha in plan.ToAddSha256) {
			desiredRevoked.Add(sha);
		}

		foreach (var sha in plan.ToRemoveSha256) {
			desiredRevoked.Remove(sha);
		}

		return desiredRevoked;
	}

	public static bool HasArchive(AdapterLedgerEntry owned, string key) {
		foreach (var item in owned.ArchivedCerts) {
			if (string.Equals(item.Alias, key, StringComparison.Ordinal)) {
				return true;
			}
		}

		return false;
	}

	public static void ArchiveTextIfAbsent(List<ArchivedCert> archived, AdapterLedgerEntry owned, string key, string value) {
		if (!HasArchive(owned, key)) {
			archived.Add(new ArchivedCert(key, key, Convert.ToBase64String(Encoding.UTF8.GetBytes(value))));
		}
	}

	public static string? TryReadArchiveText(AdapterLedgerEntry owned, string key) {
		foreach (var rec in owned.ArchivedCerts) {
			if (!string.Equals(rec.Alias, key, StringComparison.Ordinal)) {
				continue;
			}

			if (string.IsNullOrEmpty(rec.Base64Der)) {
				return null;
			}

			try {
				return Encoding.UTF8.GetString(Convert.FromBase64String(rec.Base64Der));
			}
			catch (FormatException) {
				return null;
			}
		}

		return null;
	}

	public static void RestoreOrRemoveManagedVar(
		EnvVarEngine envVarEngine,
		AdapterLedgerEntry owned,
		string archiveKey,
		string varName,
		string expectedManagedValue,
		TargetScope scope) {
		var prior = TryReadArchiveText(owned, archiveKey);
		if (!string.IsNullOrWhiteSpace(prior)) {
			envVarEngine.SetManagedVar(varName, prior, scope);
		}
		else {
			envVarEngine.RemoveManagedVarIfMatching(varName, expectedManagedValue, scope);
		}
	}

	public static bool PathsMatch(string? a, string? b) {
		if (string.IsNullOrWhiteSpace(a) || string.IsNullOrWhiteSpace(b)) {
			return false;
		}

		try {
			var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
			return string.Equals(Path.GetFullPath(a.Trim().Trim('"')), Path.GetFullPath(b.Trim().Trim('"')), cmp);
		}
		catch (ArgumentException) {
			return false;
		}
	}
}
