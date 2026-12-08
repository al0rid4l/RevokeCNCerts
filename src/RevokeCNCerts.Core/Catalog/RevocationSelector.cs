using RevokeCNCerts.Core.Models;

namespace RevokeCNCerts.Core.Catalog;

public static class RevocationSelector {
	public static IReadOnlyList<LoadedCertEntry> Select(
		LoadedCatalog catalog,
		DesiredPolicy policy,
		AllowlistConfig allowlist,
		string platformKey,
		DateTimeOffset utcNow) {
		if (!catalog.Index.Presets.TryGetValue(policy.Preset, out var preset)) {
			throw new ArgumentException($"Unknown preset '{policy.Preset}'.", nameof(policy));
		}

		var regions = new HashSet<CertRegion>(preset.Regions);
		if (policy.IncludeHkMo is true) {
			regions.Add(CertRegion.HkMo);
		}
		else if (policy.IncludeHkMo is false) {
			regions.Remove(CertRegion.HkMo);
		}

		if (policy.IncludeGlobalMalicious is true) {
			regions.Add(CertRegion.GlobalMalicious);
		}
		else if (policy.IncludeGlobalMalicious is false) {
			regions.Remove(CertRegion.GlobalMalicious);
		}

		var categories = new HashSet<CertCategory>(preset.Categories);
		if (policy.IncludeLocalCa is true) {
			categories.Add(CertCategory.LocalCa);
		}
		else if (policy.IncludeLocalCa is false) {
			categories.Remove(CertCategory.LocalCa);
		}

		var codeSigningTiers = new HashSet<CodeSigningTier>(preset.CodeSigningTiers);
		if (policy.CodeSigning is { } csMode) {
			switch (csMode) {
				case CodeSigningMode.None:
					categories.Remove(CertCategory.CodeSigning);
					codeSigningTiers.Clear();
					break;
				case CodeSigningMode.Intrusive:
					categories.Add(CertCategory.CodeSigning);
					codeSigningTiers.Clear();
					codeSigningTiers.Add(CodeSigningTier.Intrusive);
					break;
				case CodeSigningMode.All:
					categories.Add(CertCategory.CodeSigning);
					codeSigningTiers.Clear();
					codeSigningTiers.Add(CodeSigningTier.Intrusive);
					codeSigningTiers.Add(CodeSigningTier.BigTech);
					break;
			}
		}

		var includeExpired = policy.IncludeExpired is true;
		var allowedSha256 = new HashSet<string>(allowlist.Sha256, StringComparer.OrdinalIgnoreCase);
		var allowedOrgs = new HashSet<string>(allowlist.Orgs, StringComparer.OrdinalIgnoreCase);

		var selected = new List<LoadedCertEntry>();
		foreach (var item in catalog.Entries) {
			var meta = item.Metadata;

			if (allowedSha256.Contains(meta.Sha256) || allowedOrgs.Contains(meta.Org)) {
				continue;
			}

			if (!regions.Contains(meta.Region) || !categories.Contains(meta.Category)) {
				continue;
			}

			if (!MatchesPlatform(meta, platformKey)) {
				continue;
			}

			if (meta.Category == CertCategory.CodeSigning) {
				if (!string.Equals(platformKey, "windows", StringComparison.OrdinalIgnoreCase)) {
					continue;
				}

				if (meta.Tier is null || !codeSigningTiers.Contains(meta.Tier.Value)) {
					continue;
				}
			}

			var isExpired = item.Certificate.NotAfter < utcNow;
			if (isExpired && !includeExpired && !MustKeepWhenExpired(meta)) {
				continue;
			}

			selected.Add(item);
		}

		return selected;
	}

	private static bool MatchesPlatform(CertEntry meta, string platformKey) {
		foreach (var p in meta.Platforms) {
			if (string.Equals(p, "all", StringComparison.OrdinalIgnoreCase)
				|| string.Equals(p, platformKey, StringComparison.OrdinalIgnoreCase)) {
				return true;
			}
		}

		return false;
	}

	private static bool MustKeepWhenExpired(CertEntry meta) =>
		meta.Category == CertCategory.CodeSigning
		|| meta.Severity == CertSeverity.High
		|| meta.Region == CertRegion.GlobalMalicious;
}