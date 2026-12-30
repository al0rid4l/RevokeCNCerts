using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Engines.Linux;

namespace RevokeCNCerts.Adapters.Os;

public sealed class LinuxOsAdapter(LinuxPkiEngine engine) : ITargetAdapter {
	public const string AdapterId = "os-linux";

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.Os;
	public string DisplayName => "Linux System CA Trust Store";
	public IReadOnlyList<string> SupportedPlatforms => ["linux"];
	public TargetScope SupportedScope => TargetScope.System;
	public TargetMode Mode => TargetMode.Mutating;

	public TrustStoreModel TrustStoreModel =>
		IsP11Kit(engine.DetectDistroTrustKind())
			? TrustStoreModel.ExplicitDistrust
			: TrustStoreModel.PositiveTrustOnly;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) {
		if (effectiveScope == TargetScope.User || engine.IsNixOs()) {
			return [];
		}

		var kind = engine.DetectDistroTrustKind();
		return kind switch {
			LinuxDistroTrustKind.P11KitArch =>
				[new TargetInstance(Id, "p11-kit-arch", "Linux p11-kit Trust Store (Arch)", TargetScope.System, engine.GetP11KitBlacklistDirectory(kind))],
			LinuxDistroTrustKind.P11KitRedHat =>
				[new TargetInstance(Id, "p11-kit-redhat", "Linux p11-kit Trust Store (RHEL/Fedora)", TargetScope.System, engine.GetP11KitBlacklistDirectory(kind))],
			LinuxDistroTrustKind.P11KitOpenSuse =>
				[new TargetInstance(Id, "p11-kit-opensuse", "Linux p11-kit Trust Store (openSUSE)", TargetScope.System, engine.GetP11KitBlacklistDirectory(kind))],
			LinuxDistroTrustKind.DebianCaCertificates =>
				[new TargetInstance(Id, "debian-ca-certificates", "Linux ca-certificates (Debian/Ubuntu)", TargetScope.System, "/etc/ca-certificates.conf")],
			_ => []
		};
	}

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
		var kind = engine.DetectDistroTrustKind();
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, desired);

		if (IsP11Kit(kind)) {
			var blocked = engine.ListP11KitBlockedSha256(kind);
			return TrustStoreFilter.ComputeDelta(blocked, applicable, unsupported, owned, instance);
		}

		if (kind == LinuxDistroTrustKind.DebianCaCertificates) {
			var activeTrusted = engine.ListDebianActiveTrustedRootSha256();
			var effectivelyBlocked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
			foreach (var item in applicable) {
				if (!activeTrusted.Contains(item.Metadata.Sha256)) {
					effectivelyBlocked.Add(item.Metadata.Sha256);
				}
			}

			return TrustStoreFilter.ComputeDelta(
				effectivelyBlocked,
				applicable,
				unsupported,
				owned,
				instance,
				notes: unsupported.Count > 0
					? "Debian ca-certificates is PositiveTrustOnly; intermediate and cross-signed entries cannot be distrusted at the OS layer."
					: null);
		}

		return new TargetPlan(instance, [], [], [], [.. desired.Select(static d => d.Metadata.Sha256)], "Unsupported Linux trust layout.");
	}

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) {
		var kind = engine.DetectDistroTrustKind();
		if (IsP11Kit(kind)) {
			var added = new List<string>(plan.ToAddSha256.Count);
			try {
				foreach (var sha in plan.ToAddSha256) {
					if (entriesBySha256.TryGetValue(sha, out var entry)) {
						engine.WriteP11KitDistrust(entry, kind);
						added.Add(sha);
					}
				}

				var removed = new List<string>(plan.ToRemoveSha256.Count);
				foreach (var sha in plan.ToRemoveSha256) {
					if (engine.RemoveP11KitDistrust(kind, sha)) {
						removed.Add(sha);
					}
				}

				if (added.Count > 0 || removed.Count > 0) {
					engine.RefreshTrustStore(kind);
				}

				return new ApplyResult(plan.Instance, true, added, removed, []);
			}
			catch {
				foreach (var sha in added) {
					_ = engine.RemoveP11KitDistrust(kind, sha);
				}

				throw;
			}
		}

		if (kind == LinuxDistroTrustKind.DebianCaCertificates) {
			var (added, removed) = engine.ApplyDebianExclusionsDetailed(plan.ToAddSha256, plan.ToRemoveSha256, baselineBackup, baselineDir);
			return new ApplyResult(plan.Instance, true, added, removed, []);
		}

		return new ApplyResult(plan.Instance, false, [], [], [], ErrorMessage: "Unsupported Linux CA trust layout.");
	}

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var kind = engine.DetectDistroTrustKind();
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, desired);
		var unsupportedShas = unsupported.Select(static x => x.Metadata.Sha256).ToList();

		if (IsP11Kit(kind)) {
			var blocked = engine.ListP11KitBlockedSha256(kind);
			var extractedBundle = engine.FindExtractedCaBundlePath(kind);
			HashSet<string>? leakedInBundle = null;
			if (extractedBundle is not null) {
				var rootProbeSet = new HashSet<string>(
					applicable.Where(static x => x.Metadata.Category == CertCategory.RootCa).Select(static x => x.Metadata.Sha256),
					StringComparer.OrdinalIgnoreCase);
				if (rootProbeSet.Count > 0) {
					var inspection = CaBundleEngine.InspectBundle(extractedBundle, rootProbeSet);
					if (!inspection.IsValid) {
						return new VerifyResult(
							instance,
							VerifyStatus.Drifted,
							[],
							[.. applicable.Select(static x => x.Metadata.Sha256)],
							unsupportedShas,
							Reason: inspection.Error ?? $"Extracted Linux CA bundle '{extractedBundle}' is invalid.");
					}

					leakedInBundle = new HashSet<string>(inspection.PresentRevokedSha256, StringComparer.OrdinalIgnoreCase);
				}
			}

			var covered = new List<string>();
			var missing = new List<string>();
			foreach (var item in applicable) {
				var sha = item.Metadata.Sha256;
				if (blocked.Contains(sha) && (leakedInBundle is null || !leakedInBundle.Contains(sha))) {
					covered.Add(sha);
				}
				else {
					missing.Add(sha);
				}
			}

			var status = missing.Count > 0 ? VerifyStatus.Drifted : VerifyStatus.Protected;
			var reason = leakedInBundle is { Count: > 0 }
				? $"{leakedInBundle.Count} revoked root CA(s) remain present in extracted bundle '{extractedBundle}' (re-run trust store refresh or check custom trust sources)."
				: null;
			return new VerifyResult(instance, status, covered, missing, unsupportedShas, reason);
		}

		if (kind == LinuxDistroTrustKind.DebianCaCertificates) {
			var activeTrusted = new HashSet<string>(engine.ListDebianActiveTrustedRootSha256(), StringComparer.OrdinalIgnoreCase);
			var extractedBundle = engine.FindExtractedCaBundlePath(kind);
			var leakedInBundleCount = 0;
			if (extractedBundle is not null && applicable.Count > 0) {
				var probeSet = new HashSet<string>(applicable.Select(static x => x.Metadata.Sha256), StringComparer.OrdinalIgnoreCase);
				var inspection = CaBundleEngine.InspectBundle(extractedBundle, probeSet);
				if (!inspection.IsValid) {
					return new VerifyResult(
						instance,
						VerifyStatus.Drifted,
						[],
						[.. applicable.Select(static x => x.Metadata.Sha256)],
						unsupportedShas,
						Reason: inspection.Error ?? $"Extracted Debian CA bundle '{extractedBundle}' is invalid.");
				}

				leakedInBundleCount = inspection.PresentRevokedSha256.Count;
				foreach (var sha in inspection.PresentRevokedSha256) {
					activeTrusted.Add(sha);
				}
			}

			var covered = new List<string>();
			var missing = new List<string>();
			foreach (var item in applicable) {
				if (activeTrusted.Contains(item.Metadata.Sha256)) {
					missing.Add(item.Metadata.Sha256);
				}
				else {
					covered.Add(item.Metadata.Sha256);
				}
			}

			var status = missing.Count > 0
				? VerifyStatus.Drifted
				: (unsupportedShas.Count > 0 ? VerifyStatus.PartiallyProtected : VerifyStatus.Protected);
			var reason = leakedInBundleCount > 0
				? $"{leakedInBundleCount} revoked root CA(s) remain active in '{extractedBundle}' (check /usr/local/share/ca-certificates or run update-ca-certificates)."
				: (status == VerifyStatus.PartiallyProtected
					? "All matching root CAs removed via ca-certificates.conf; intermediate/cross-signed entries require ExplicitDistrust stores (e.g. browser/p11-kit)."
					: null);
			return new VerifyResult(instance, status, covered, missing, unsupportedShas, reason);
		}

		return new VerifyResult(instance, VerifyStatus.Unsupported, [], [], unsupportedShas, "Unrecognized Linux CA trust layout.");
	}

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		var kind = engine.DetectDistroTrustKind();
		if (IsP11Kit(kind)) {
			var anyRemoved = false;
			foreach (var sha in owned.OwnedSha256) {
				if (engine.RemoveP11KitDistrust(kind, sha)) {
					anyRemoved = true;
				}
			}

			if (anyRemoved) {
				engine.RefreshTrustStore(kind);
			}

			return;
		}

		if (kind == LinuxDistroTrustKind.DebianCaCertificates) {
			engine.RestoreDebianExclusions(owned.OwnedSha256, baselineBackup, baselineDir, rawBaseline, force);
		}
	}

	private static bool IsP11Kit(LinuxDistroTrustKind kind) =>
		kind is LinuxDistroTrustKind.P11KitArch or LinuxDistroTrustKind.P11KitRedHat or LinuxDistroTrustKind.P11KitOpenSuse;
}