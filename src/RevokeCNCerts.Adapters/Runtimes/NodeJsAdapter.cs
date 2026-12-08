using System.Text;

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
	private const string FlagUseBundledCa = "--use-bundled-ca";
	private const string ArchiveSslCertFileKey = "env:SSL_CERT_FILE";
	private const string ArchiveRemovedFlagsKey = "env-flags:NODE_OPTIONS";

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
		var hasConflict = HasConflictingCaFlags(nodeOpts);
		var envReady = EnvVarEngine.ContainsToken(nodeOpts, FlagUseOpenSslCa)
			&& !hasConflict
			&& PathsMatch(sslFile, expectedBundle);

		var blocked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		if (envReady) {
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

		var note = hasConflict
			? $"Will replace conflicting '--use-system-ca'/'--use-bundled-ca' with '{FlagUseOpenSslCa}' (Node.js refuses to start if both are set) and set {VarSslCertFile}='{expectedBundle}'."
			: $"Uses '{FlagUseOpenSslCa}' (replaces bundled Mozilla roots; '--use-system-ca' is additive in Node.js) with {VarSslCertFile}='{expectedBundle}'.";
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

		var scope = plan.Instance.Scope;
		var bundlePath = plan.Instance.Location ?? bundleContext.GetBundlePath(scope);
		var currentNodeOpts = envVarEngine.GetScopeValue(VarNodeOptions, scope);
		var currentSslFile = envVarEngine.GetScopeValue(VarSslCertFile, scope);
		var hasConflict = HasConflictingCaFlags(currentNodeOpts);
		var alreadyConfigured = plan.ToAddSha256.Count == 0
			&& plan.ToRemoveSha256.Count == 0
			&& !hasConflict
			&& EnvVarEngine.ContainsToken(currentNodeOpts, FlagUseOpenSslCa)
			&& PathsMatch(currentSslFile, bundlePath)
			&& CaBundleEngine.InspectBundle(bundlePath, new HashSet<string>(StringComparer.OrdinalIgnoreCase)).IsValid;

		if (alreadyConfigured) {
			return new ApplyResult(plan.Instance, true, [], [], []);
		}

		var desiredRevoked = new HashSet<string>(plan.AlreadySatisfiedSha256, StringComparer.OrdinalIgnoreCase);
		foreach (var sha in plan.ToAddSha256) {
			desiredRevoked.Add(sha);
		}

		foreach (var sha in plan.ToRemoveSha256) {
			desiredRevoked.Remove(sha);
		}

		var archived = new List<ArchivedCert>();
		var removedConflictingFlags = new List<string>();
		if (EnvVarEngine.ContainsToken(currentNodeOpts, FlagUseSystemCa)) {
			_ = envVarEngine.RemoveTokenFromVar(VarNodeOptions, FlagUseSystemCa, scope);
			removedConflictingFlags.Add(FlagUseSystemCa);
		}

		if (EnvVarEngine.ContainsToken(currentNodeOpts, FlagUseBundledCa)) {
			_ = envVarEngine.RemoveTokenFromVar(VarNodeOptions, FlagUseBundledCa, scope);
			removedConflictingFlags.Add(FlagUseBundledCa);
		}

		if (removedConflictingFlags.Count > 0 && !HasArchive(owned, ArchiveRemovedFlagsKey)) {
			archived.Add(new ArchivedCert(
				ArchiveRemovedFlagsKey,
				ArchiveRemovedFlagsKey,
				Convert.ToBase64String(Encoding.UTF8.GetBytes(string.Join(' ', removedConflictingFlags)))));
		}

		if (!string.IsNullOrWhiteSpace(currentSslFile)
			&& !PathsMatch(currentSslFile, bundlePath)
			&& !HasArchive(owned, ArchiveSslCertFileKey)) {
			archived.Add(new ArchivedCert(
				ArchiveSslCertFileKey,
				ArchiveSslCertFileKey,
				Convert.ToBase64String(Encoding.UTF8.GetBytes(currentSslFile))));
		}

		var isUserScope = scope == TargetScope.User;
		_ = caBundleEngine.BuildFilteredBundle(baseRoots, desiredRevoked, bundlePath, isUserScope);

		_ = envVarEngine.EnsureTokenInVar(VarNodeOptions, FlagUseOpenSslCa, scope);
		envVarEngine.SetManagedVar(VarSslCertFile, bundlePath, scope);

		return new ApplyResult(plan.Instance, true, plan.ToAddSha256, plan.ToRemoveSha256, archived);
	}

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, tlsDesired);
		var unsupportedShas = unsupported.Select(static u => u.Metadata.Sha256).ToList();

		var nodeOpts = envVarEngine.GetEffectiveValue(VarNodeOptions, TargetScope.All);
		if (HasConflictingCaFlags(nodeOpts)) {
			var detail = EnvVarEngine.ContainsToken(nodeOpts, FlagUseOpenSslCa)
				? "Conflicting Node.js CA flags in NODE_OPTIONS: Node.js refuses to start when '--use-openssl-ca' is combined with '--use-system-ca' or '--use-bundled-ca'."
				: "NODE_OPTIONS has '--use-system-ca' or '--use-bundled-ca' without '--use-openssl-ca'; Node.js still trusts its built-in Mozilla CN roots.";
			return new VerifyResult(
				instance,
				VerifyStatus.Drifted,
				[],
				[.. applicable.Select(static x => x.Metadata.Sha256)],
				unsupportedShas,
				Reason: detail);
		}

		if (!EnvVarEngine.ContainsToken(nodeOpts, FlagUseOpenSslCa)) {
			return new VerifyResult(
				instance,
				VerifyStatus.Drifted,
				[],
				[.. applicable.Select(static x => x.Metadata.Sha256)],
				unsupportedShas,
				Reason: "NODE_OPTIONS does not include '--use-openssl-ca'; Node.js is using its built-in Mozilla CA bundle.");
		}

		var sslFile = envVarEngine.GetEffectiveValue(VarSslCertFile, TargetScope.All);
		string? activeBundle;
		if (!string.IsNullOrWhiteSpace(sslFile)) {
			if (!File.Exists(sslFile)) {
				return new VerifyResult(
					instance,
					VerifyStatus.Drifted,
					[],
					[.. applicable.Select(static x => x.Metadata.Sha256)],
					unsupportedShas,
					Reason: $"SSL_CERT_FILE points to non-existent file '{sslFile}'.");
			}

			activeBundle = sslFile;
		}
		else {
			activeBundle = OperatingSystem.IsLinux() ? OsTrustInheritanceChecker.FindFirstExistingLinuxCaBundle() : null;
		}

		if (string.IsNullOrWhiteSpace(activeBundle)) {
			return new VerifyResult(
				instance,
				VerifyStatus.Drifted,
				[],
				[.. applicable.Select(static x => x.Metadata.Sha256)],
				unsupportedShas,
				Reason: "NODE_OPTIONS has '--use-openssl-ca', but SSL_CERT_FILE is unset and no Linux system CA bundle was found.");
		}

		var desiredSet = new HashSet<string>(applicable.Select(static x => x.Metadata.Sha256), StringComparer.OrdinalIgnoreCase);
		var inspection = CaBundleEngine.InspectBundle(activeBundle, desiredSet);
		if (!inspection.IsValid) {
			return new VerifyResult(
				instance,
				VerifyStatus.Drifted,
				[],
				[.. applicable.Select(static x => x.Metadata.Sha256)],
				unsupportedShas,
				Reason: inspection.Error ?? $"Invalid Node.js CA bundle '{activeBundle}'.");
		}

		var stillPresent = new HashSet<string>(inspection.PresentRevokedSha256, StringComparer.OrdinalIgnoreCase);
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

		var restoredFlags = TryReadArchiveText(owned, ArchiveRemovedFlagsKey);
		if (!string.IsNullOrWhiteSpace(restoredFlags)) {
			foreach (var flag in restoredFlags.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries)) {
				_ = envVarEngine.EnsureTokenInVar(VarNodeOptions, flag, scope);
			}
		}

		var priorSslCertFile = TryReadArchiveText(owned, ArchiveSslCertFileKey);
		if (!string.IsNullOrWhiteSpace(priorSslCertFile)) {
			envVarEngine.SetManagedVar(VarSslCertFile, priorSslCertFile, scope);
		}
		else {
			envVarEngine.RemoveManagedVarIfMatching(VarSslCertFile, bundlePath, scope);
		}

		var reqBundle = envVarEngine.GetScopeValue("REQUESTS_CA_BUNDLE", scope);
		var pipCert = envVarEngine.GetScopeValue("PIP_CERT", scope);
		if (!PathsMatch(reqBundle, bundlePath) && !PathsMatch(pipCert, bundlePath) && File.Exists(bundlePath)) {
			File.Delete(bundlePath);
		}
	}

	private static bool HasConflictingCaFlags(string? nodeOpts) =>
		EnvVarEngine.ContainsToken(nodeOpts, FlagUseSystemCa)
		|| EnvVarEngine.ContainsToken(nodeOpts, FlagUseBundledCa);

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
