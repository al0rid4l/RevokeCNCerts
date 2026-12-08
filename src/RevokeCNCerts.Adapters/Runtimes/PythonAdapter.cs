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

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.Runtime;
	public string DisplayName => "Python (requests / pip / certifi / conda / uv)";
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
		var envMatches = PathsMatch(reqPath, expectedBundle)
			&& PathsMatch(pipPath, expectedBundle)
			&& File.Exists(expectedBundle);

		var blocked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		if (envMatches) {
			var desiredSet = new HashSet<string>(applicable.Select(static x => x.Metadata.Sha256), StringComparer.OrdinalIgnoreCase);
			var stillPresent = new HashSet<string>(CaBundleEngine.FindPresentRevokedRoots(expectedBundle, desiredSet), StringComparer.OrdinalIgnoreCase);
			foreach (var item in applicable) {
				if (!stillPresent.Contains(item.Metadata.Sha256)) {
					blocked.Add(item.Metadata.Sha256);
				}
			}

			foreach (var ownedSha in owned.OwnedSha256) {
				if (!desiredSet.Contains(ownedSha)) {
					var stillAbsent = CaBundleEngine.FindPresentRevokedRoots(expectedBundle, new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ownedSha }).Count == 0;
					if (stillAbsent) {
						blocked.Add(ownedSha);
					}
				}
			}
		}

		var note = unsupported.Count > 0
			? $"PositiveTrustOnly: sets {VarRequestsCaBundle} & {VarPipCert} -> '{expectedBundle}'; {unsupported.Count} non-root TLS entries unsupported."
			: $"Sets {VarRequestsCaBundle} & {VarPipCert} -> '{expectedBundle}'.";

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

		var bundlePath = plan.Instance.Location ?? bundleContext.GetBundlePath(plan.Instance.Scope);
		var desiredRevoked = new HashSet<string>(plan.AlreadySatisfiedSha256, StringComparer.OrdinalIgnoreCase);
		foreach (var sha in plan.ToAddSha256) {
			desiredRevoked.Add(sha);
		}

		foreach (var sha in plan.ToRemoveSha256) {
			desiredRevoked.Remove(sha);
		}

		var isUserScope = plan.Instance.Scope == TargetScope.User;
		_ = caBundleEngine.BuildFilteredBundle(baseRoots, desiredRevoked, bundlePath, isUserScope);

		envVarEngine.SetManagedVar(VarRequestsCaBundle, bundlePath, plan.Instance.Scope);
		envVarEngine.SetManagedVar(VarPipCert, bundlePath, plan.Instance.Scope);

		return new ApplyResult(plan.Instance, true, plan.ToAddSha256, plan.ToRemoveSha256, []);
	}

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, tlsDesired);
		var unsupportedShas = unsupported.Select(static u => u.Metadata.Sha256).ToList();

		var reqPath = envVarEngine.GetEffectiveValue(VarRequestsCaBundle, TargetScope.All);
		var pipPath = envVarEngine.GetEffectiveValue(VarPipCert, TargetScope.All);

		if (string.IsNullOrWhiteSpace(reqPath) || !File.Exists(reqPath) || string.IsNullOrWhiteSpace(pipPath) || !File.Exists(pipPath)) {
			return new VerifyResult(
				instance,
				VerifyStatus.Drifted,
				[],
				[.. applicable.Select(static x => x.Metadata.Sha256)],
				unsupportedShas,
				Reason: $"{VarRequestsCaBundle} and/or {VarPipCert} is not configured to an existing filtered CA bundle.");
		}

		var desiredSet = new HashSet<string>(applicable.Select(static x => x.Metadata.Sha256), StringComparer.OrdinalIgnoreCase);
		var presentInReq = new HashSet<string>(CaBundleEngine.FindPresentRevokedRoots(reqPath, desiredSet), StringComparer.OrdinalIgnoreCase);
		var presentInPip = PathsMatch(reqPath, pipPath)
			? presentInReq
			: new HashSet<string>(CaBundleEngine.FindPresentRevokedRoots(pipPath, desiredSet), StringComparer.OrdinalIgnoreCase);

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
			? $"Python CA bundle excludes all targeted root CAs; {unsupportedShas.Count} non-root TLS entries are unsupported by PositiveTrustOnly bundles."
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
		envVarEngine.RemoveManagedVarIfMatching(VarRequestsCaBundle, bundlePath, scope);
		envVarEngine.RemoveManagedVarIfMatching(VarPipCert, bundlePath, scope);

		var sslCertFile = envVarEngine.GetScopeValue("SSL_CERT_FILE", scope);
		if (!PathsMatch(sslCertFile, bundlePath) && File.Exists(bundlePath)) {
			File.Delete(bundlePath);
		}
	}

	private static bool PathsMatch(string? a, string? b) {
		if (string.IsNullOrWhiteSpace(a) || string.IsNullOrWhiteSpace(b)) {
			return false;
		}

		var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
		return string.Equals(Path.GetFullPath(a.Trim()), Path.GetFullPath(b.Trim()), cmp);
	}
}
