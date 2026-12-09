using RevokeCNCerts.Adapters.Runtimes;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;

namespace RevokeCNCerts.Adapters.Apps;

public sealed class ContainerHostAdapter(
	string id,
	string displayName,
	IReadOnlyList<string> executableNames,
	OsTrustInheritanceChecker osTrustChecker,
	IRuntimeExecutableLocator executableLocator,
	string scopeBoundaryNote) : ITargetAdapter {
	public const string DockerHostId = "app-docker-host";
	public const string FlatpakHostId = "app-flatpak-host";

	public string Id => id;
	public TargetCategory Category => TargetCategory.App;
	public string DisplayName => displayName;
	public IReadOnlyList<string> SupportedPlatforms => ["linux"];
	public TargetScope SupportedScope => TargetScope.System;
	public TargetMode Mode => TargetMode.VerifyOnly;
	public TrustStoreModel TrustStoreModel => TrustStoreModel.PositiveTrustOnly;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) {
		if (effectiveScope == TargetScope.User) {
			return [];
		}

		var exe = executableLocator.FindExecutable([.. executableNames]);
		if (exe is null) {
			return [];
		}

		return [new TargetInstance(Id, Id + "-linux", DisplayName, TargetScope.System, exe)];
	}

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		var cov = osTrustChecker.EvaluateTlsCoverage(tlsDesired);
		var blocked = new HashSet<string>(cov.CoveredSha256, StringComparer.OrdinalIgnoreCase);
		var unsupportedSet = new HashSet<string>(cov.UnsupportedSha256, StringComparer.OrdinalIgnoreCase);
		var applicable = tlsDesired.Where(e => !unsupportedSet.Contains(e.Metadata.Sha256)).ToList();
		var unsupported = tlsDesired.Where(e => unsupportedSet.Contains(e.Metadata.Sha256)).ToList();
		return TrustStoreFilter.ComputeDelta(blocked, applicable, unsupported, owned, instance, scopeBoundaryNote);
	}

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) =>
		new(plan.Instance, true, [], [], [], Notes: $"VerifyOnly: {scopeBoundaryNote}");

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		var cov = osTrustChecker.EvaluateTlsCoverage(tlsDesired);

		if (cov.MissingSha256.Count > 0) {
			return new VerifyResult(
				instance,
				VerifyStatus.Drifted,
				cov.CoveredSha256,
				cov.MissingSha256,
				cov.UnsupportedSha256,
				Reason: $"Host Linux CA bundle is missing {cov.MissingSha256.Count} revoked root(s). {scopeBoundaryNote}");
		}

		if (cov.UnsupportedSha256.Count > 0) {
			return new VerifyResult(
				instance,
				VerifyStatus.PartiallyProtected,
				cov.CoveredSha256,
				[],
				cov.UnsupportedSha256,
				Reason: $"Host pulls inherit PositiveTrustOnly Linux CA bundle ({cov.UnsupportedSha256.Count} non-root entries uncovered). {scopeBoundaryNote}");
		}

		return new VerifyResult(
			instance,
			VerifyStatus.Inherited,
			cov.CoveredSha256,
			[],
			[],
			Reason: $"Host pulls inherit verified Linux CA bundle. {scopeBoundaryNote}");
	}

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		// VerifyOnly host audit adapter.
	}

	public static IReadOnlyList<ContainerHostAdapter> CreateStandardSet(
		OsTrustInheritanceChecker osTrustChecker,
		IRuntimeExecutableLocator executableLocator) =>
		[
			new(
				DockerHostId,
				"Docker / Podman (Linux Host Daemon Pulls)",
				["docker", "podman"],
				osTrustChecker,
				executableLocator,
				"Covers Linux host daemon registry pulls only; container image interiors and Windows/macOS Docker Desktop Linux VMs are explicitly excluded."),
			new(
				FlatpakHostId,
				"Flatpak (Linux Host Pulls)",
				["flatpak"],
				osTrustChecker,
				executableLocator,
				"Covers Linux host Flatpak repository pulls only; isolated sandbox app runtimes (e.g., org.freedesktop.Platform) are read-only and explicitly excluded.")
		];
}
