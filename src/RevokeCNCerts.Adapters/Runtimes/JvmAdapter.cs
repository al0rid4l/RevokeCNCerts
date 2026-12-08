using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Jvm;

namespace RevokeCNCerts.Adapters.Runtimes;

public sealed class JvmAdapter(
	JvmCacertsEngine jvmEngine,
	IReadOnlyList<string>? searchRootsOverride = null,
	string? userHomeOverride = null) : ITargetAdapter {
	public const string AdapterId = "runtime-jvm";

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.Runtime;
	public string DisplayName => "Java Runtime (JDK/JRE cacerts)";
	public IReadOnlyList<string> SupportedPlatforms => ["all"];
	public TargetScope SupportedScope => TargetScope.All;
	public TargetMode Mode => TargetMode.Mutating;
	public TrustStoreModel TrustStoreModel => TrustStoreModel.PositiveTrustOnly;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) {
		var roots = searchRootsOverride ?? JvmInstallationLocator.GetDefaultSearchRoots(userHomeOverride: userHomeOverride);
		var found = JvmInstallationLocator.Discover(roots, userHomeOverride);
		var instances = new List<TargetInstance>(found.Count);
		foreach (var item in found) {
			if (effectiveScope != TargetScope.All && item.Scope != effectiveScope) {
				continue;
			}

			instances.Add(new TargetInstance(Id, item.CacertsPath, item.DisplayName, item.Scope, item.CacertsPath));
		}

		return instances;
	}

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
		var cacertsPath = instance.Location ?? instance.InstanceId;
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, tlsDesired);

		IReadOnlyList<JvmTrustedCert> currentCerts;
		try {
			currentCerts = jvmEngine.ListTrustedCerts(cacertsPath);
		}
		catch (AdapterOperationException ex) {
			return new TargetPlan(
				instance,
				[],
				[],
				[],
				[.. desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).Select(static e => e.Metadata.Sha256)],
				Notes: ex.Message);
		}

		var presentShas = new HashSet<string>(currentCerts.Select(static c => c.Sha256), StringComparer.OrdinalIgnoreCase);

		// For PositiveTrustOnly stores, "currently blocked" means NOT present in cacerts!
		var blockedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		foreach (var item in applicable) {
			if (!presentShas.Contains(item.Metadata.Sha256)) {
				blockedSet.Add(item.Metadata.Sha256);
			}
		}

		// Any owned SHA-256 no longer in desired (e.g. newly allowlisted) that is still absent must be re-imported!
		foreach (var ownedSha in owned.OwnedSha256) {
			if (!presentShas.Contains(ownedSha)) {
				blockedSet.Add(ownedSha);
			}
		}

		var note = unsupported.Count > 0
			? $"PositiveTrustOnly: {unsupported.Count} non-root TLS entries (intermediate/cross-signed/org_tls) cannot be expressed in JVM cacerts."
			: null;

		return TrustStoreFilter.ComputeDelta(blockedSet, applicable, unsupported, owned, instance, note);
	}

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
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

		var outcome = jvmEngine.ApplyChanges(
			cacertsPath,
			removeSet,
			restoreCerts,
			baselineBackup,
			baselineDir,
			Id,
			isUserScope);

		return new ApplyResult(plan.Instance, true, outcome.RemovedSha256, outcome.RestoredSha256, outcome.NewlyArchived);
	}

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var cacertsPath = instance.Location ?? instance.InstanceId;
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, tlsDesired);

		IReadOnlyList<JvmTrustedCert> currentCerts;
		try {
			currentCerts = jvmEngine.ListTrustedCerts(cacertsPath);
		}
		catch (AdapterOperationException ex) {
			return new VerifyResult(
				instance,
				VerifyStatus.Unsupported,
				[],
				[],
				[.. desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).Select(static e => e.Metadata.Sha256)],
				Reason: ex.Message);
		}

		var presentShas = new HashSet<string>(currentCerts.Select(static c => c.Sha256), StringComparer.OrdinalIgnoreCase);
		var covered = new List<string>();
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
			reason = $"{missing.Count} revoked root CA(s) are still present in JVM cacerts.";
		}
		else if (unsupportedShas.Count > 0) {
			status = VerifyStatus.PartiallyProtected;
			reason = $"All targeted root CAs are absent from JVM cacerts; {unsupportedShas.Count} non-root TLS entries are unsupported by PositiveTrustOnly cacerts.";
		}
		else {
			status = VerifyStatus.Protected;
		}

		return new VerifyResult(instance, status, covered, missing, unsupportedShas, reason);
	}

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		var cacertsPath = instance.Location ?? instance.InstanceId;
		jvmEngine.Restore(cacertsPath, owned, baselineBackup, baselineDir, rawBaseline, force, isUserScope: instance.Scope == TargetScope.User);
	}
}
