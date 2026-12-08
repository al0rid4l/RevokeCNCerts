using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;

namespace RevokeCNCerts.Adapters.Runtimes;

public sealed class BunAdapter(
	RuntimeBundleContext bundleContext,
	IRuntimeExecutableLocator executableLocator) : ITargetAdapter {
	public const string AdapterId = "runtime-bun";

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.Runtime;
	public string DisplayName => "Bun (Compiled-In Mozilla CA Bundle)";
	public IReadOnlyList<string> SupportedPlatforms => ["all"];
	public TargetScope SupportedScope => TargetScope.All;
	public TargetMode Mode => TargetMode.VerifyOnly;
	public TrustStoreModel TrustStoreModel => TrustStoreModel.PositiveTrustOnly;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) {
		if (executableLocator.FindExecutable("bun") is null) {
			return [];
		}

		var scope = effectiveScope == TargetScope.User ? TargetScope.User : TargetScope.System;
		return [new TargetInstance(Id, "bun-runtime", DisplayName, scope)];
	}

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
		var tlsShas = desired
			.Where(static e => e.Metadata.Category != CertCategory.CodeSigning)
			.Select(static e => e.Metadata.Sha256)
			.ToList();
		return new TargetPlan(instance, [], [], [], tlsShas, BuildUnsupportedReason(instance.Scope));
	}

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) =>
		new(plan.Instance, true, [], [], [], Notes: BuildUnsupportedReason(plan.Instance.Scope));

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var tlsShas = desired
			.Where(static e => e.Metadata.Category != CertCategory.CodeSigning)
			.Select(static e => e.Metadata.Sha256)
			.ToList();
		return new VerifyResult(
			instance,
			VerifyStatus.Unsupported,
			[],
			[],
			tlsShas,
			Reason: BuildUnsupportedReason(instance.Scope));
	}

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		// VerifyOnly adapter; no mutations performed.
	}

	private string BuildUnsupportedReason(TargetScope scope) {
		var bundlePath = bundleContext.GetBundlePath(scope);
		return $"Bun uses a compiled-in Mozilla CA bundle that cannot be subtracted via env vars alone (NODE_USE_SYSTEM_CA=1 and SSL_CERT_FILE are additive by default). Run 'bun --use-openssl-ca' with SSL_CERT_FILE='{bundlePath}' to replace Bun's bundled CA store.";
	}
}
