using System.Security.Cryptography;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Jvm;

namespace RevokeCNCerts.Adapters.Apps;

public sealed class JetBrainsAdapter(
	JvmCacertsEngine jvmEngine,
	IReadOnlyList<string>? searchRootsOverride = null,
	string? userHomeOverride = null) : ITargetAdapter {
	public const string AdapterId = "app-jetbrains";
	private readonly Dictionary<string, string?> _keytoolByCacerts =
		new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.App;
	public string DisplayName => "JetBrains IDEs & Android Studio (JBR cacerts)";
	public IReadOnlyList<string> SupportedPlatforms => ["all"];
	public TargetScope SupportedScope => TargetScope.All;
	public TargetMode Mode => TargetMode.Mutating;
	public TrustStoreModel TrustStoreModel => TrustStoreModel.PositiveTrustOnly;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) {
		var roots = searchRootsOverride ?? JetBrainsInstallationLocator.GetDefaultSearchRoots(userHomeOverride: userHomeOverride);
		var found = JetBrainsInstallationLocator.Discover(roots, userHomeOverride);
		var instances = new List<TargetInstance>(found.Count);
		foreach (var item in found) {
			_keytoolByCacerts[item.CacertsPath] = item.KeytoolPath;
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

		if (!TryListCerts(cacertsPath, out var currentCerts, out var errorReason)) {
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
			? $"PositiveTrustOnly: {unsupported.Count} non-root TLS entries cannot be expressed in JetBrains JBR cacerts."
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

		_keytoolByCacerts.TryGetValue(cacertsPath, out var keytoolPath);
		var outcome = jvmEngine.ApplyChanges(
			cacertsPath,
			removeSet,
			restoreCerts,
			baselineBackup,
			baselineDir,
			Id,
			isUserScope,
			keytoolPathOverride: keytoolPath);

		return new ApplyResult(plan.Instance, true, outcome.RemovedSha256, outcome.RestoredSha256, outcome.NewlyArchived);
	}

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var cacertsPath = instance.Location ?? instance.InstanceId;
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, tlsDesired);

		if (!TryListCerts(cacertsPath, out var currentCerts, out var errorReason)) {
			return new VerifyResult(
				instance,
				VerifyStatus.Unsupported,
				[],
				[],
				[.. tlsDesired.Select(static e => e.Metadata.Sha256)],
				Reason: errorReason);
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
			reason = $"{missing.Count} revoked root CA(s) are still present in JetBrains JBR cacerts.";
		}
		else if (unsupportedShas.Count > 0) {
			status = VerifyStatus.PartiallyProtected;
			reason = $"All targeted root CAs are absent from JBR cacerts; {unsupportedShas.Count} non-root TLS entries unsupported by PositiveTrustOnly cacerts.";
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
		_keytoolByCacerts.TryGetValue(cacertsPath, out var keytoolPath);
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

	private bool TryListCerts(string cacertsPath, out IReadOnlyList<JvmTrustedCert> certs, out string? errorReason) {
		_keytoolByCacerts.TryGetValue(cacertsPath, out var keytoolPath);
		try {
			certs = jvmEngine.ListTrustedCerts(cacertsPath, keytoolPathOverride: keytoolPath);
			errorReason = null;
			return true;
		}
		catch (Exception ex) when (ex is AdapterOperationException or UnauthorizedAccessException or IOException or CryptographicException) {
			certs = [];
			errorReason = ex.Message;
			return false;
		}
	}
}
