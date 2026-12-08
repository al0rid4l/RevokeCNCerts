using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Engines.EnvVars;

namespace RevokeCNCerts.Adapters.Runtimes;

public sealed class NodeJsAdapter(
	EnvVarEngine envVarEngine,
	CaBundleEngine caBundleEngine,
	RuntimeBundleContext bundleContext,
	IRuntimeExecutableLocator executableLocator) : ITargetAdapter {
	public const string AdapterId = "runtime-nodejs";
	private const string VarNodeOptions = "NODE_OPTIONS";
	private const string VarSslCertFile = "SSL_CERT_FILE";
	private const string FlagUseOpenSslCa = "--use-openssl-ca";
	private const string FlagUseSystemCa = "--use-system-ca";

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.Runtime;
	public string DisplayName => "Node.js (NODE_OPTIONS --use-openssl-ca + SSL_CERT_FILE)";
	public IReadOnlyList<string> SupportedPlatforms => ["all"];
	public TargetScope SupportedScope => TargetScope.All;
	public TargetMode Mode => TargetMode.Mutating;
	public TrustStoreModel TrustStoreModel => TrustStoreModel.PositiveTrustOnly;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) {
		if (executableLocator.FindExecutable("node") is null) {
			return [];
		}

		var instanceScope = effectiveScope == TargetScope.User ? TargetScope.User : TargetScope.System;
		var bundlePath = bundleContext.GetBundlePath(instanceScope);
		var instId = instanceScope == TargetScope.User ? "nodejs-env-user" : "nodejs-env-system";
		return [new TargetInstance(Id, instId, DisplayName, instanceScope, bundlePath)];
	}

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, tlsDesired);
		var expectedBundle = instance.Location ?? bundleContext.GetBundlePath(instance.Scope);

		var nodeOpts = envVarEngine.GetScopeValue(VarNodeOptions, instance.Scope);
		var sslFile = envVarEngine.GetScopeValue(VarSslCertFile, instance.Scope);
		var envReady = EnvVarEngine.ContainsToken(nodeOpts, FlagUseOpenSslCa)
			&& PathsMatch(sslFile, expectedBundle)
			&& File.Exists(expectedBundle);

		var blocked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		if (envReady) {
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

		var note = $"Uses '{FlagUseOpenSslCa}' (replaces bundled Mozilla roots; note '--use-system-ca' is additive in Node.js and keeps bundled CN roots trusted) with {VarSslCertFile}='{expectedBundle}'.";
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
			throw new AdapterOperationException("Catalog base-roots.pem path is unavailable to build managed Node.js CA bundle.");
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

		_ = envVarEngine.EnsureTokenInVar(VarNodeOptions, FlagUseOpenSslCa, plan.Instance.Scope);
		envVarEngine.SetManagedVar(VarSslCertFile, bundlePath, plan.Instance.Scope);

		return new ApplyResult(plan.Instance, true, plan.ToAddSha256, plan.ToRemoveSha256, []);
	}

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, tlsDesired);
		var unsupportedShas = unsupported.Select(static u => u.Metadata.Sha256).ToList();

		var nodeOpts = envVarEngine.GetEffectiveValue(VarNodeOptions, TargetScope.All);
		if (!EnvVarEngine.ContainsToken(nodeOpts, FlagUseOpenSslCa)) {
			var detail = EnvVarEngine.ContainsToken(nodeOpts, FlagUseSystemCa)
				? "NODE_OPTIONS has '--use-system-ca' without '--use-openssl-ca'; in Node.js '--use-system-ca' is additive and still trusts bundled Mozilla CN roots."
				: "NODE_OPTIONS does not include '--use-openssl-ca'; Node.js is using its built-in Mozilla CA bundle.";
			return new VerifyResult(
				instance,
				VerifyStatus.Drifted,
				[],
				[.. applicable.Select(static x => x.Metadata.Sha256)],
				unsupportedShas,
				Reason: detail);
		}

		var sslFile = envVarEngine.GetEffectiveValue(VarSslCertFile, TargetScope.All);
		var activeBundle = !string.IsNullOrWhiteSpace(sslFile) && File.Exists(sslFile)
			? sslFile
			: (OperatingSystem.IsLinux() ? OsTrustInheritanceChecker.FindFirstExistingLinuxCaBundle() : null);

		if (string.IsNullOrWhiteSpace(activeBundle) || !File.Exists(activeBundle)) {
			return new VerifyResult(
				instance,
				VerifyStatus.Drifted,
				[],
				[.. applicable.Select(static x => x.Metadata.Sha256)],
				unsupportedShas,
				Reason: "NODE_OPTIONS has '--use-openssl-ca', but SSL_CERT_FILE does not point to an existing filtered CA bundle.");
		}

		var desiredSet = new HashSet<string>(applicable.Select(static x => x.Metadata.Sha256), StringComparer.OrdinalIgnoreCase);
		var stillPresent = new HashSet<string>(CaBundleEngine.FindPresentRevokedRoots(activeBundle, desiredSet), StringComparer.OrdinalIgnoreCase);
		var covered = new List<string>();
		var missing = new List<string>();
		foreach (var item in applicable) {
			if (stillPresent.Contains(item.Metadata.Sha256)) {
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
				Reason: $"{missing.Count} revoked root CA(s) are still present in '{activeBundle}'.");
		}

		var status = unsupportedShas.Count > 0 ? VerifyStatus.PartiallyProtected : VerifyStatus.Protected;
		var reason = status == VerifyStatus.PartiallyProtected
			? $"Node.js uses '--use-openssl-ca' with filtered bundle '{activeBundle}'; {unsupportedShas.Count} non-root TLS entries are unsupported by PositiveTrustOnly bundles."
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
		_ = envVarEngine.RemoveTokenFromVar(VarNodeOptions, FlagUseOpenSslCa, scope);
		envVarEngine.RemoveManagedVarIfMatching(VarSslCertFile, bundlePath, scope);

		var reqBundle = envVarEngine.GetScopeValue("REQUESTS_CA_BUNDLE", scope);
		var pipCert = envVarEngine.GetScopeValue("PIP_CERT", scope);
		if (!PathsMatch(reqBundle, bundlePath) && !PathsMatch(pipCert, bundlePath) && File.Exists(bundlePath)) {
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
