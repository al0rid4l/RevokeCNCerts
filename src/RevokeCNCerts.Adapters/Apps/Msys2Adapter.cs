using System.ComponentModel;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Engines.Linux;
using RevokeCNCerts.Engines.Process;

namespace RevokeCNCerts.Adapters.Apps;

public sealed class Msys2Adapter(
	IProcessRunner processRunner,
	IFileOwnershipRestorer ownershipRestorer,
	IReadOnlyList<string>? candidateRootsOverride = null,
	string? userHomeOverride = null) : ITargetAdapter {
	public const string AdapterId = "app-msys2";
	private readonly Dictionary<string, string?> _subsystemByRoot = new(StringComparer.OrdinalIgnoreCase);

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.App;
	public string DisplayName => "MSYS2 (p11-kit /etc/pki/ca-trust)";
	public IReadOnlyList<string> SupportedPlatforms => ["windows"];
	public TargetScope SupportedScope => TargetScope.All;
	public TargetMode Mode => TargetMode.Mutating;
	public TrustStoreModel TrustStoreModel => TrustStoreModel.ExplicitDistrust;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) {
		var roots = candidateRootsOverride ?? Msys2InstallationLocator.GetDefaultCandidateRoots(userHomeOverride);
		var found = Msys2InstallationLocator.Discover(roots, userHomeOverride);
		var instances = new List<TargetInstance>(found.Count);
		foreach (var item in found) {
			_subsystemByRoot[item.RootDir] = item.SubsystemName;
			if (effectiveScope != TargetScope.All && item.Scope != effectiveScope) {
				continue;
			}

			instances.Add(new TargetInstance(Id, item.RootDir, item.DisplayName, item.Scope, item.RootDir));
		}

		return instances;
	}

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
		var tlsDesired = FilterTlsEntries(desired);
		var msys2Root = instance.Location ?? instance.InstanceId;
		var engine = new LinuxPkiEngine(processRunner, ownershipRestorer, msys2Root);
		var blocked = new HashSet<string>(engine.ListP11KitBlockedSha256(LinuxDistroTrustKind.P11KitRedHat), StringComparer.OrdinalIgnoreCase);

		var (bundleValid, leakedShas, bundleError) = InspectExtractedBundle(msys2Root, tlsDesired);
		if (!bundleValid) {
			blocked.Clear();
		}
		else {
			foreach (var leaked in leakedShas) {
				blocked.Remove(leaked);
			}
		}

		return TrustStoreFilter.ComputeDelta(blocked, tlsDesired, [], owned, instance, bundleError);
	}

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) {
		var msys2Root = plan.Instance.Location ?? plan.Instance.InstanceId;
		var engine = new LinuxPkiEngine(processRunner, ownershipRestorer, msys2Root);

		var added = new List<string>(plan.ToAddSha256.Count);
		var removed = new List<string>(plan.ToRemoveSha256.Count);
		var newlyWrittenFiles = new List<string>(plan.ToAddSha256.Count);
		var existingBefore = engine.ListP11KitBlockedSha256(LinuxDistroTrustKind.P11KitRedHat);

		try {
			foreach (var sha in plan.ToAddSha256) {
				if (entriesBySha256.TryGetValue(sha, out var entry) && entry.Metadata.Category != CertCategory.CodeSigning) {
					var wasAbsent = !existingBefore.Contains(sha);
					engine.WriteP11KitDistrust(entry, LinuxDistroTrustKind.P11KitRedHat);
					if (wasAbsent) {
						newlyWrittenFiles.Add(sha);
					}

					added.Add(sha);
				}
			}

			foreach (var sha in plan.ToRemoveSha256) {
				if (engine.RemoveP11KitDistrust(LinuxDistroTrustKind.P11KitRedHat, sha)) {
					removed.Add(sha);
				}
			}

			var needsRefresh = added.Count > 0
				|| removed.Count > 0
				|| !InspectExtractedBundle(msys2Root, []).IsValid;
			if (needsRefresh) {
				RefreshMsys2Trust(msys2Root);
			}

			return new ApplyResult(plan.Instance, true, added, removed, []);
		}
		catch (Exception ex) when (ex is AdapterOperationException or IOException or UnauthorizedAccessException or Win32Exception or InvalidOperationException) {
			foreach (var sha in newlyWrittenFiles) {
				_ = engine.RemoveP11KitDistrust(LinuxDistroTrustKind.P11KitRedHat, sha);
			}

			if (ex is Win32Exception or InvalidOperationException) {
				throw new AdapterOperationException($"Failed to refresh MSYS2 trust store at '{msys2Root}': {ex.Message}", ex);
			}

			throw;
		}
	}

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var tlsDesired = FilterTlsEntries(desired);
		var msys2Root = instance.Location ?? instance.InstanceId;
		var engine = new LinuxPkiEngine(processRunner, ownershipRestorer, msys2Root);
		var blocked = engine.ListP11KitBlockedSha256(LinuxDistroTrustKind.P11KitRedHat);

		var (bundleValid, leakedShas, bundleError) = InspectExtractedBundle(msys2Root, tlsDesired);
		if (!bundleValid) {
			return new VerifyResult(
				instance,
				VerifyStatus.Drifted,
				[],
				[.. tlsDesired.Select(static x => x.Metadata.Sha256)],
				[],
				Reason: bundleError ?? "MSYS2 extracted tls-ca-bundle.pem is missing, empty, or corrupt.");
		}

		var covered = new List<string>();
		var missing = new List<string>();
		foreach (var item in tlsDesired) {
			var inBlacklist = blocked.Contains(item.Metadata.Sha256);
			var leakedInBundle = leakedShas.Contains(item.Metadata.Sha256);
			if (inBlacklist && !leakedInBundle) {
				covered.Add(item.Metadata.Sha256);
			}
			else {
				missing.Add(item.Metadata.Sha256);
			}
		}

		var status = missing.Count > 0 ? VerifyStatus.Drifted : VerifyStatus.Protected;
		var reason = missing.Count > 0
			? $"{missing.Count} certificate(s) missing from MSYS2 p11-kit blacklist or still present in tls-ca-bundle.pem."
			: null;
		return new VerifyResult(instance, status, covered, missing, [], reason);
	}

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		if (owned.OwnedSha256.Count == 0) {
			return;
		}

		var msys2Root = instance.Location ?? instance.InstanceId;
		var engine = new LinuxPkiEngine(processRunner, ownershipRestorer, msys2Root);
		var removedAny = false;
		foreach (var sha in owned.OwnedSha256) {
			if (engine.RemoveP11KitDistrust(LinuxDistroTrustKind.P11KitRedHat, sha)) {
				removedAny = true;
			}
		}

		if (removedAny) {
			RefreshMsys2Trust(msys2Root);
		}
	}

	private static (bool IsValid, HashSet<string> LeakedShas, string? Error) InspectExtractedBundle(
		string msys2Root,
		IReadOnlyList<LoadedCertEntry> tlsDesired) {
		var extractedBundle = Path.Combine(msys2Root, "etc", "pki", "ca-trust", "extracted", "pem", "tls-ca-bundle.pem");
		var desiredSet = new HashSet<string>(tlsDesired.Select(static e => e.Metadata.Sha256), StringComparer.OrdinalIgnoreCase);
		var inspection = CaBundleEngine.InspectBundle(extractedBundle, desiredSet);
		if (!inspection.IsValid) {
			return (false, new HashSet<string>(StringComparer.OrdinalIgnoreCase), inspection.Error);
		}

		return (true, new HashSet<string>(inspection.PresentRevokedSha256, StringComparer.OrdinalIgnoreCase), null);
	}

	private void RefreshMsys2Trust(string msys2Root) {
		_subsystemByRoot.TryGetValue(msys2Root, out var subsys);
		var hostMsysRoot = string.IsNullOrEmpty(subsys)
			? msys2Root
			: (Path.GetDirectoryName(msys2Root) ?? msys2Root);

		var shellExe = Path.Combine(hostMsysRoot, "usr", "bin", "bash.exe");
		if (!File.Exists(shellExe)) {
			shellExe = Path.Combine(hostMsysRoot, "usr", "bin", "sh.exe");
		}

		var scriptWinPath = string.IsNullOrEmpty(subsys)
			? Path.Combine(hostMsysRoot, "usr", "bin", "update-ca-trust")
			: Path.Combine(msys2Root, "bin", "update-ca-trust");
		var scriptPosixPath = string.IsNullOrEmpty(subsys)
			? "/usr/bin/update-ca-trust"
			: $"/{subsys}/bin/update-ca-trust";

		if (!File.Exists(shellExe) || !File.Exists(scriptWinPath)) {
			throw new AdapterOperationException(
				$"MSYS2 update-ca-trust or POSIX shell not found under '{hostMsysRoot}' (expected '{scriptWinPath}').");
		}

		// Use non-login '-c' with explicit PATH so /etc/profile and user ~/.bash_profile do not run with side effects!
		var command = string.IsNullOrEmpty(subsys)
			? $"PATH=/usr/local/bin:/usr/bin:/bin {scriptPosixPath}"
			: $"PATH=/{subsys}/bin:/usr/local/bin:/usr/bin:/bin {scriptPosixPath}";

		var res = processRunner.Run(shellExe, ["-c", command], hostMsysRoot);
		if (res.ExitCode != 0) {
			throw new AdapterOperationException(
				$"MSYS2 {scriptPosixPath} failed (exit {res.ExitCode}): {res.StdErr.Trim()} {res.StdOut.Trim()}".Trim());
		}
	}

	private static List<LoadedCertEntry> FilterTlsEntries(IReadOnlyList<LoadedCertEntry> desired) =>
		[.. desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning)];
}
