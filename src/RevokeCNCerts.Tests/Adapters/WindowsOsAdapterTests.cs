using System.Security.Cryptography.X509Certificates;

using RevokeCNCerts.Adapters.Os;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Windows;
using RevokeCNCerts.Tests.Engines;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Adapters;

public sealed class WindowsOsAdapterTests {
	[Fact]
	public void AdapterPlansAppliesVerifiesAndRestoresTlsAndCodeSigningCerts() {
		var fakeStore = new WindowsStoreEngineTests.InMemoryWindowsCertificateStore();
		var engine = new WindowsStoreEngine(fakeStore, DisallowedOnlyCodeSigningPolicyProvider.Instance);
		var adapter = new WindowsOsAdapter(engine);

		var root = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var codeSign = EphemeralCertFactory.CreateCodeSigningLeaf("CN=Intrusive Co, C=CN");
		var unowned = EphemeralCertFactory.CreateRootCa("CN=User Own Block, C=US");
		fakeStore.AddToDisallowed(StoreLocation.LocalMachine, unowned.RawDer);

		var rootLoaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(root.Certificate));
		var csLoaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cs-1", "Intrusive", "Co", codeSign, CertRegion.Cn, CertCategory.CodeSigning, CertSeverity.Medium, CodeSigningTier.Intrusive),
			X509CertificateHelper.FromX509Certificate2(codeSign.Certificate));

		var desired = new List<LoadedCertEntry> { rootLoaded, csLoaded };
		var bySha = desired.ToDictionary(static x => x.Metadata.Sha256, StringComparer.OrdinalIgnoreCase);

		var instances = adapter.Detect(TargetScope.All);
		Assert.Single(instances);
		Assert.Equal("LocalMachine", instances[0].InstanceId);

		var owned = AdapterLedgerEntry.Empty(adapter.Id, instances[0].InstanceId);
		var plan = adapter.Plan(instances[0], desired, owned);
		Assert.Equal(2, plan.ToAddSha256.Count);
		Assert.Empty(plan.UnsupportedSha256);

		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var apply = adapter.Apply(plan, bySha, backup, Path.GetTempPath(), owned);
		Assert.True(apply.Succeeded);
		Assert.Equal(2, apply.AddedSha256.Count);
		Assert.Empty(fakeStore.ListDisallowedSha256(StoreLocation.CurrentUser));

		var verify = adapter.Verify(instances[0], desired);
		Assert.Equal(VerifyStatus.Protected, verify.Status);

		var updatedOwned = new AdapterLedgerEntry(adapter.Id, instances[0].InstanceId, apply.AddedSha256, []);
		adapter.Restore(instances[0], updatedOwned, backup, Path.GetTempPath(), rawBaseline: false, force: false);

		var afterRestore = fakeStore.ListDisallowedSha256(StoreLocation.LocalMachine);
		Assert.Single(afterRestore);
		Assert.Contains(unowned.Sha256, afterRestore);
	}
}