using System.Text;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Engines.EnvVars;

namespace RevokeCNCerts.Adapters.Runtimes;

public sealed class PythonAdapter(
	EnvVarEngine envVarEngine,
	CaBundleEngine caBundleEngine,
	RuntimeBundleContext bundleContext,
	IRuntimeExecutableLocator executableLocator) : ITargetAdapter {
	public const string AdapterId = "runtime-python";
	private const string VarRequestsCaBundle = "REQUESTS_CA_BUNDLE";
	private const string VarPipCert = "PIP_CERT";
	private const string ArchiveReqKey = "env:REQUESTS_CA_BUNDLE";
	private const string ArchivePipKey = "env:PIP_CERT";

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.Runtime;
	public string DisplayName => "Python (requests / pip / conda)";
	public IReadOnlyList<string> SupportedPlatforms => ["all"];
	public TargetScope SupportedScope => TargetScope.All;
	public TargetMode Mode => TargetMode.Mutating;
	public TrustStoreModel TrustStoreModel => TrustStoreModel.PositiveTrustOnly;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) {
		var exe = executableLocator.FindExecutable("python3", "python", "py", "pip3", "pip", "uv", "conda");
		if (exe is null) {
			return [];
		}

		var instanceScope = effectiveScope == TargetScope.User ? TargetScope.User : TargetScope.System;
		var bundlePath = bundleContext.GetBundlePath(instanceScope);
		var instId = instanceScope == TargetScope.User ? "python-env-user" : "python-env-system";
		return [new TargetInstance(Id, instId, DisplayName, instanceScope, bundlePath)];
	}

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, tlsDesired);
		var expectedBundle = instance.Location ?? bundleContext.GetBundlePath(instance.Scope);

		var reqPath = envVarEngine.GetScopeValue(VarRequestsCaBundle, instance.Scope);
		var pipPath = envVarEngine.GetScopeValue(VarPipCert, instance.Scope);
		var envMatches = PathsMatch(reqPath, expectedBundle) && PathsMatch(pipPath, expectedBundle);

		var blocked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		if (envMatches) {
			var probeSet = new HashSet<string>(applicable.Select(static x => x.Metadata.Sha256), StringComparer.OrdinalIgnoreCase);
			foreach (var ownedSha in owned.OwnedSha256) {
				probeSet.Add(ownedSha);
			}

			var inspection = CaBundleEngine.InspectBundle(expectedBundle, probeSet);
			if (inspection.IsValid) {
				var stillPresent = new HashSet<string>(inspection.PresentRevokedSha256, StringComparer.OrdinalIgnoreCase);
				foreach (var sha in probeSet) {
					if (!stillPresent.Contains(sha)) {
						blocked.Add(sha);
					}
				}
			}
		}

		var note = unsupported.Count > 0
			? $"PositiveTrustOnly: sets {VarRequestsCaBundle} & {VarPipCert} -> '{expectedBundle}' (direct certifi.where()/uv/stdlib ssl require SSL_CERT_FILE); {unsupported.Count} non-root TLS entries unsupported."
			: $"Sets {VarRequestsCaBundle} & {VarPipCert} -> '{expectedBundle}' (direct certifi.where()/uv/stdlib ssl require SSL_CERT_FILE).";

		return TrustStoreFilter.ComputeDelta(blocked, applicable, unsupported, owned, instance, note);
	}

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) {
		var baseRoots = bundleContext.ActiveBaseRootsPemPath;
		if (string.IsNullOrWhiteSpace(baseRoots) || !File.Exists(baseRoots)) {
			throw new AdapterOperationException("Catalog base-roots.pem path is unavailable to build managed Python CA bundle.");
		}

		var scope = plan.Instance.Scope;
		var bundlePath = plan.Instance.Location ?? bundleContext.GetBundlePath(scope);
		var priorReq = envVarEngine.GetScopeValue(VarRequestsCaBundle, scope);
		var priorPip = envVarEngine.GetScopeValue(VarPipCert, scope);

		var alreadyConfigured = plan.ToAddSha256.Count == 0
			&& plan.ToRemoveSha256.Count == 0
			&& PathsMatch(priorReq, bundlePath)
			&& PathsMatch(priorPip, bundlePath)
			&& CaBundleEngine.InspectBundle(bundlePath, new HashSet<string>(StringComparer.OrdinalIgnoreCase)).IsValid;

		if (alreadyConfigured) {
			return new ApplyResult(plan.Instance, true, [], [], []);
		}

		var archived = new List<ArchivedCert>();
		if (!string.IsNullOrWhiteSpace(priorReq) && !PathsMatch(priorReq, bundlePath) && !HasArchive(owned, ArchiveReqKey)) {
			archived.Add(new ArchivedCert(ArchiveReqKey, ArchiveReqKey, Convert.ToBase64String(Encoding.UTF8.GetBytes(priorReq))));
		}

		if (!string.IsNullOrWhiteSpace(priorPip) && !PathsMatch(priorPip, bundlePath) && !HasArchive(owned, ArchivePipKey)) {
			archived.Add(new ArchivedCert(ArchivePipKey, ArchivePipKey, Convert.ToBase64String(Encoding.UTF8.GetBytes(priorPip))));
		}

		var desiredRevoked = new HashSet<string>(plan.AlreadySatisfiedSha256, StringComparer.OrdinalIgnoreCase);
		foreach (var sha in plan.ToAddSha256) {
			desiredRevoked.Add(sha);
		}

		foreach (var sha in plan.ToRemoveSha256) {
			desiredRevoked.Remove(sha);
		}

		var isUserScope = scope == TargetScope.User;
		_ = caBundleEngine.BuildFilteredBundle(baseRoots, desiredRevoked, bundlePath, isUserScope);

		envVarEngine.SetManagedVar(VarRequestsCaBundle, bundlePath, scope);
		envVarEngine.SetManagedVar(VarPipCert, bundlePath, scope);

		return new ApplyResult(plan.Instance, true, plan.ToAddSha256, plan.ToRemoveSha256, archived);
	}

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, tlsDesired);
		var unsupportedShas = unsupported.Select(static u => u.Metadata.Sha256).ToList();

		var reqPath = envVarEngine.GetEffectiveValue(VarRequestsCaBundle, TargetScope.All);
		var pipPath = envVarEngine.GetEffectiveValue(VarPipCert, TargetScope.All);

		if (string.IsNullOrWhiteSpace(reqPath) || string.IsNullOrWhiteSpace(pipPath)) {
			return new VerifyResult(
				instance,
				VerifyStatus.Drifted,
				[],
				[.. applicable.Select(static x => x.Metadata.Sha256)],
				unsupportedShas,
				Reason: $"{VarRequestsCaBundle} and/or {VarPipCert} is not configured to an existing filtered CA bundle.");
		}

		var desiredSet = new HashSet<string>(applicable.Select(static x => x.Metadata.Sha256), StringComparer.OrdinalIgnoreCase);
		var reqInspection = CaBundleEngine.InspectBundle(reqPath, desiredSet);
		var pipInspection = PathsMatch(reqPath, pipPath) ? reqInspection : CaBundleEngine.InspectBundle(pipPath, desiredSet);
		if (!reqInspection.IsValid || !pipInspection.IsValid) {
			return new VerifyResult(
				instance,
				VerifyStatus.Drifted,
				[],
				[.. applicable.Select(static x => x.Metadata.Sha256)],
				unsupportedShas,
				Reason: reqInspection.Error ?? pipInspection.Error ?? "Python CA bundle is empty, missing, or corrupt.");
		}

		var presentInReq = new HashSet<string>(reqInspection.PresentRevokedSha256, StringComparer.OrdinalIgnoreCase);
		var presentInPip = new HashSet<string>(pipInspection.PresentRevokedSha256, StringComparer.OrdinalIgnoreCase);

		var covered = new List<string>();
		var missing = new List<string>();
		foreach (var item in applicable) {
			if (presentInReq.Contains(item.Metadata.Sha256) || presentInPip.Contains(item.Metadata.Sha256)) {
				missing.Add(item.Metadata.Sha256);
			}
			else {
				covered.Add(item.Metadata.Sha256);
			}
		}

		if (missing.Count > 0) {
			return new VerifyResult(
				instance,
				VerifyStatus.Drifted,
				covered,
				missing,
				unsupportedShas,
				Reason: $"{missing.Count} revoked root CA(s) are still present in the active Python CA bundle.");
		}

		var status = unsupportedShas.Count > 0 ? VerifyStatus.PartiallyProtected : VerifyStatus.Protected;
		var reason = status == VerifyStatus.PartiallyProtected
			? $"Python CA bundle excludes all targeted root CAs ({VarRequestsCaBundle}/{VarPipCert}); {unsupportedShas.Count} non-root TLS entries unsupported (direct certifi.where()/uv require SSL_CERT_FILE)."
			: null;
		return new VerifyResult(instance, status, covered, [], unsupportedShas, reason);
	}

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		var scope = owned.Scope ?? instance.Scope;
		var bundlePath = instance.Location ?? bundleContext.GetBundlePath(scope);

		var priorReq = TryReadArchiveText(owned, ArchiveReqKey);
		if (!string.IsNullOrWhiteSpace(priorReq)) {
			envVarEngine.SetManagedVar(VarRequestsCaBundle, priorReq, scope);
		}
		else {
			envVarEngine.RemoveManagedVarIfMatching(VarRequestsCaBundle, bundlePath, scope);
		}

		var priorPip = TryReadArchiveText(owned, ArchivePipKey);
		if (!string.IsNullOrWhiteSpace(priorPip)) {
			envVarEngine.SetManagedVar(VarPipCert, priorPip, scope);
		}
		else {
			envVarEngine.RemoveManagedVarIfMatching(VarPipCert, bundlePath, scope);
		}

		var sslCertFile = envVarEngine.GetScopeValue("SSL_CERT_FILE", scope);
		if (!PathsMatch(sslCertFile, bundlePath) && File.Exists(bundlePath)) {
			File.Delete(bundlePath);
		}
	}

	private static bool HasArchive(AdapterLedgerEntry owned, string key) =>
		owned.ArchivedCerts.Any(a => string.Equals(a.Alias, key, StringComparison.Ordinal));

	private static string? TryReadArchiveText(AdapterLedgerEntry owned, string key) {
		var rec = owned.ArchivedCerts.FirstOrDefault(a => string.Equals(a.Alias, key, StringComparison.Ordinal));
		if (rec is null || string.IsNullOrEmpty(rec.Base64Der)) {
			return null;
		}

		try {
			return Encoding.UTF8.GetString(Convert.FromBase64String(rec.Base64Der));
		}
		catch (FormatException) {
			return null;
		}
	}

	private static bool PathsMatch(string? a, string? b) {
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
