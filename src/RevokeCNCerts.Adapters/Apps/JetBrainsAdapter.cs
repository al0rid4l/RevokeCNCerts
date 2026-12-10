using RevokeCNCerts.Adapters.Runtimes;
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

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) =>
		JvmAdapterOperations.Plan(jvmEngine, _keytoolByCacerts, instance, desired, owned, "JetBrains JBR cacerts", "JetBrains JBR cacerts");

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) =>
		JvmAdapterOperations.Apply(jvmEngine, _keytoolByCacerts, Id, plan, baselineBackup, baselineDir, owned);

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) =>
		JvmAdapterOperations.Verify(jvmEngine, _keytoolByCacerts, instance, desired, "JetBrains JBR cacerts", "JetBrains JBR cacerts");

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) =>
		JvmAdapterOperations.Restore(jvmEngine, _keytoolByCacerts, instance, owned, baselineBackup, baselineDir, rawBaseline, force);
}
