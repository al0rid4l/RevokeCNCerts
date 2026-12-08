using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Core;

public sealed class RevocationOrchestratorTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_OrchTests_" + Guid.NewGuid().ToString("N"));
	private readonly LoadedCatalog _catalog;
	private readonly string _rootSha;
	private readonly string _crossSha;

	public RevocationOrchestratorTests() {
		Directory.CreateDirectory(_tempRoot);
		var root = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var issuer = EphemeralCertFactory.CreateRootCa("CN=Foreign Issuer, C=US");
		using var crossKey = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
		var cross = EphemeralCertFactory.CreateCrossSignedCa("CN=CN Cross, C=CN", crossKey, issuer.Certificate);

		var rootEntry = EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var crossEntry = EphemeralCertFactory.CreateEntry("cn-cross", "CN Cross", "CFCA", cross, CertRegion.Cn, CertCategory.CrossSignedCa, CertSeverity.High);

		_rootSha = root.Sha256;
		_crossSha = cross.Sha256;
		var dir = Path.Combine(_tempRoot, "catalog");
		EphemeralCertFactory.WriteValidCatalogDirectory(dir, serial: 3, [(rootEntry, root), (crossEntry, cross)]);
		_catalog = CatalogLoader.LoadAndVerify(dir);
	}

	[Fact]
	public void NonElevatedApplySystemScopeThrowsElevationRequiredAndWritesNothing() {
		var adapter = new FakeAdapter("os-sys", TargetScope.System, TrustStoreModel.ExplicitDistrust);
		var orch = CreateOrchestrator([adapter], isElevated: false);

		Assert.Throws<ElevationRequiredException>(() =>
			orch.Apply(_catalog, DesiredPolicy.Default, AllowlistConfig.Empty, TargetScope.System, OwnedLedger.Empty, Path.Combine(_tempRoot, "base")));

		Assert.Equal(0, adapter.ApplyCallCount);
		Assert.Empty(adapter.Store);
	}

	[Fact]
	public void NonElevatedVerifyAuditsSystemAndUserOnFreshPcAndRespectsPartiallyProtectedExitCode() {
		var sysAdapter = new FakeAdapter("os-sys", TargetScope.System, TrustStoreModel.ExplicitDistrust);
		var posAdapter = new FakeAdapter("os-pos", TargetScope.User, TrustStoreModel.PositiveTrustOnly);
		var orch = CreateOrchestrator([sysAdapter, posAdapter], isElevated: false);

		var freshVerify = orch.Verify(_catalog, DesiredPolicy.Default, AllowlistConfig.Empty, hasEverApplied: false);
		Assert.False(freshVerify.HasEverApplied);
		Assert.Equal(ExitCodes.Drifted, freshVerify.ExitCode);

		// Satisfy both: sysAdapter gets both certs; posAdapter gets only RootCa (CrossSignedCa is unsupported).
		sysAdapter.Store.Add(_rootSha);
		sysAdapter.Store.Add(_crossSha);
		posAdapter.Store.Add(_rootSha);

		var verified = orch.Verify(_catalog, DesiredPolicy.Default, AllowlistConfig.Empty, hasEverApplied: true);
		Assert.Equal(ExitCodes.Ok, verified.ExitCode);
		Assert.Equal(VerifyStatus.Protected, verified.Results.Single(static r => r.Instance.AdapterId == "os-sys").Status);
		var posResult = verified.Results.Single(static r => r.Instance.AdapterId == "os-pos");
		Assert.Equal(VerifyStatus.PartiallyProtected, posResult.Status);
		Assert.Single(posResult.UnsupportedSha256);
		Assert.Equal(_crossSha, posResult.UnsupportedSha256[0]);
	}

	[Fact]
	public void PartialFailureCommitsSucceededAdapterAndExcludesFailedAdapter() {
		var good = new FakeAdapter("adapter-good", TargetScope.User, TrustStoreModel.ExplicitDistrust);
		var bad = new FakeAdapter("adapter-bad", TargetScope.User, TrustStoreModel.ExplicitDistrust) { ThrowOnApply = true };
		var orch = CreateOrchestrator([good, bad], isElevated: false);

		var summary = orch.Apply(_catalog, DesiredPolicy.Default, AllowlistConfig.Empty, TargetScope.User, OwnedLedger.Empty, Path.Combine(_tempRoot, "base"));

		Assert.True(summary.HasFailures);
		Assert.True(summary.UpdatedLedger.Adapters.ContainsKey(OwnedLedger.MakeKey("adapter-good", "default")));
		Assert.False(summary.UpdatedLedger.Adapters.ContainsKey(OwnedLedger.MakeKey("adapter-bad", "default")));
		Assert.Equal(2, good.Store.Count);
		Assert.Empty(bad.Store);
	}

	[Fact]
	public void ReconciliationAndRestoreNeverRemovePreExistingUnownedEntries() {
		var adapter = new FakeAdapter("os-win", TargetScope.System, TrustStoreModel.ExplicitDistrust);
		const string preExistingUserCert = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
		adapter.Store.Add(preExistingUserCert);

		var orch = CreateOrchestrator([adapter], isElevated: true);
		var first = orch.Apply(_catalog, DesiredPolicy.Default, AllowlistConfig.Empty, TargetScope.System, OwnedLedger.Empty, Path.Combine(_tempRoot, "base"));
		Assert.False(first.HasFailures);
		Assert.Equal(3, adapter.Store.Count);

		// Allowlist _rootSha and re-apply: only _rootSha is removed, preExistingUserCert stays untouched!
		var allowlist = new AllowlistConfig([_rootSha], []);
		var second = orch.Apply(_catalog, DesiredPolicy.Default, allowlist, TargetScope.System, first.UpdatedLedger, Path.Combine(_tempRoot, "base"));
		Assert.False(second.HasFailures);
		Assert.DoesNotContain(_rootSha, adapter.Store);
		Assert.Contains(_crossSha, adapter.Store);
		Assert.Contains(preExistingUserCert, adapter.Store);

		// One-click logical restore removes remaining owned entry (_crossSha) and clears ledger, preserving preExistingUserCert!
		var restored = orch.Restore(TargetScope.System, second.UpdatedLedger, Path.Combine(_tempRoot, "base"), rawBaseline: false, force: false);
		Assert.False(restored.HasFailures);
		Assert.Empty(restored.UpdatedLedger.Adapters);
		Assert.Single(adapter.Store);
		Assert.Contains(preExistingUserCert, adapter.Store);
	}

	private static RevocationOrchestrator CreateOrchestrator(IReadOnlyList<ITargetAdapter> adapters, bool isElevated) =>
		new(
			adapters,
			new FakePrivilegeChecker(isElevated),
			new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance),
			platformKeyOverride: "windows",
			clock: static () => new DateTimeOffset(2026, 12, 8, 0, 0, 0, TimeSpan.Zero));

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed class FakePrivilegeChecker(bool elevated) : IPrivilegeChecker {
		public bool IsElevated() => elevated;
	}

	private sealed class FakeAdapter(string id, TargetScope scope, TrustStoreModel model) : ITargetAdapter {
		public HashSet<string> Store { get; } = new(StringComparer.OrdinalIgnoreCase);
		public int ApplyCallCount { get; private set; }
		public bool ThrowOnApply { get; init; }

		public string Id => id;
		public TargetCategory Category => TargetCategory.Os;
		public string DisplayName => id;
		public IReadOnlyList<string> SupportedPlatforms => ["windows"];
		public TargetScope SupportedScope => scope;
		public TargetMode Mode => TargetMode.Mutating;
		public TrustStoreModel TrustStoreModel => model;

		public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) {
			if (effectiveScope != TargetScope.All && effectiveScope != scope) {
				return [];
			}

			return [new TargetInstance(Id, "default", DisplayName, scope)];
		}

		public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
			var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, desired);
			return TrustStoreFilter.ComputeDelta(Store, applicable, unsupported, owned, instance);
		}

		public ApplyResult Apply(
			TargetPlan plan,
			IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
			BaselineBackupManager baselineBackup,
			string baselineDir,
			AdapterLedgerEntry owned) {
			ApplyCallCount++;
			if (ThrowOnApply) {
				throw new AdapterOperationException("Simulated profile lock failure.");
			}

			foreach (var sha in plan.ToAddSha256) {
				Store.Add(sha);
			}

			foreach (var sha in plan.ToRemoveSha256) {
				Store.Remove(sha);
			}

			return new ApplyResult(plan.Instance, true, plan.ToAddSha256, plan.ToRemoveSha256, []);
		}

		public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
			var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, desired);
			var covered = new List<string>();
			var missing = new List<string>();
			foreach (var item in applicable) {
				if (Store.Contains(item.Metadata.Sha256)) {
					covered.Add(item.Metadata.Sha256);
				}
				else {
					missing.Add(item.Metadata.Sha256);
				}
			}

			var unsupportedShas = unsupported.Select(static x => x.Metadata.Sha256).ToList();
			var status = missing.Count > 0
				? VerifyStatus.Drifted
				: (unsupportedShas.Count > 0 ? VerifyStatus.PartiallyProtected : VerifyStatus.Protected);
			return new VerifyResult(instance, status, covered, missing, unsupportedShas);
		}

		public void Restore(
			TargetInstance instance,
			AdapterLedgerEntry owned,
			BaselineBackupManager baselineBackup,
			string baselineDir,
			bool rawBaseline,
			bool force) {
			foreach (var sha in owned.OwnedSha256) {
				Store.Remove(sha);
			}
		}
	}
}