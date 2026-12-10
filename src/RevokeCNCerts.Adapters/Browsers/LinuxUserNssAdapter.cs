using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Nss;

namespace RevokeCNCerts.Adapters.Browsers;

public sealed class LinuxUserNssAdapter(
	NssEngine nssEngine,
	string? userHomeOverride = null) : ITargetAdapter {
	public const string AdapterId = "browser-linux-nss";

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.Browser;
	public string DisplayName => "Linux Shared User NSS (~/.pki/nssdb)";
	public IReadOnlyList<string> SupportedPlatforms => ["linux"];
	public TargetScope SupportedScope => TargetScope.User;
	public TargetMode Mode => TargetMode.Mutating;
	public TrustStoreModel TrustStoreModel => TrustStoreModel.ExplicitDistrust;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) {
		if (effectiveScope == TargetScope.System) {
			return [];
		}

		var home = userHomeOverride ?? PathLayout.ResolveUserHome(HostPlatformKind.Linux);
		var nssdbDir = Path.GetFullPath(Path.Combine(home, ".pki", "nssdb"));
		if (!File.Exists(Path.Combine(nssdbDir, "cert9.db")) || !File.Exists(Path.Combine(nssdbDir, "key4.db"))) {
			return [];
		}

		return [new TargetInstance(Id, nssdbDir, DisplayName, TargetScope.User, nssdbDir)];
	}

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) =>
		NssAdapterOperations.Plan(instance, desired, owned);

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) =>
		NssAdapterOperations.Apply(
			nssEngine,
			Id,
			plan,
			entriesBySha256,
			baselineBackup,
			baselineDir,
			owned,
			missingOrCorruptMessage: "NSS database is missing or corrupt.");

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) =>
		NssAdapterOperations.Verify(instance, desired, primaryPasswordVerifyReason: "PrimaryPasswordLocked");

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) =>
		NssAdapterOperations.Restore(nssEngine, instance, owned, baselineBackup, baselineDir, rawBaseline, force);
}
