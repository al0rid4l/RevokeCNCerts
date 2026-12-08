using System.Security.Cryptography.X509Certificates;

using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Engines.Windows;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Engines;

public sealed class WindowsStoreEngineTests {
	[Fact]
	public void SystemScopeWritesOnlyLocalMachineAndNeverCurrentUser() {
		var fakeStore = new InMemoryWindowsCertificateStore();
		var engine = new WindowsStoreEngine(fakeStore, DisallowedOnlyCodeSigningPolicyProvider.Instance);
		var cert = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");

		engine.AddDisallowed(StoreLocation.LocalMachine, [cert.RawDer]);

		Assert.Contains(cert.Sha256, fakeStore.ListDisallowedSha256(StoreLocation.LocalMachine));
		Assert.Empty(fakeStore.ListDisallowedSha256(StoreLocation.CurrentUser));
	}

	[Fact]
	public void UserScopeWritesOnlyCurrentUserAndPreservesPreExistingUnownedEntries() {
		var fakeStore = new InMemoryWindowsCertificateStore();
		var engine = new WindowsStoreEngine(fakeStore, DisallowedOnlyCodeSigningPolicyProvider.Instance);
		var preExisting = EphemeralCertFactory.CreateRootCa("CN=PreExisting User Distrust, C=US");
		var owned = EphemeralCertFactory.CreateRootCa("CN=Owned CN Root, C=CN");

		fakeStore.AddToDisallowed(StoreLocation.CurrentUser, preExisting.RawDer);
		engine.AddDisallowed(StoreLocation.CurrentUser, [owned.RawDer]);

		var removed = engine.RemoveDisallowed(StoreLocation.CurrentUser, [owned.Sha256]);
		Assert.Single(removed);
		Assert.Equal(owned.Sha256, removed[0]);

		var remaining = fakeStore.ListDisallowedSha256(StoreLocation.CurrentUser);
		Assert.Contains(preExisting.Sha256, remaining);
		Assert.DoesNotContain(owned.Sha256, remaining);
	}

	[Fact]
	public void LiveWindowsCurrentUserDisallowedRoundTripWithEphemeralCert() {
		if (!OperatingSystem.IsWindows()) {
			return;
		}

		var store = new NativeWindowsCertificateStore();
		var cert = EphemeralCertFactory.CreateRootCa("CN=RevokeCNCerts Ephemeral Test CA, C=ZZ");

		try {
			Assert.DoesNotContain(cert.Sha256, store.ListDisallowedSha256(StoreLocation.CurrentUser));
			store.AddToDisallowed(StoreLocation.CurrentUser, cert.RawDer);
			Assert.Contains(cert.Sha256, store.ListDisallowedSha256(StoreLocation.CurrentUser));

			var removed = store.RemoveFromDisallowed(StoreLocation.CurrentUser, cert.Sha256);
			Assert.True(removed);
			Assert.DoesNotContain(cert.Sha256, store.ListDisallowedSha256(StoreLocation.CurrentUser));
		}
		finally {
			store.RemoveFromDisallowed(StoreLocation.CurrentUser, cert.Sha256);
		}
	}

	internal sealed class InMemoryWindowsCertificateStore : IWindowsCertificateStore {
		private readonly Dictionary<StoreLocation, HashSet<string>> _stores = new() {
			[StoreLocation.LocalMachine] = new(StringComparer.OrdinalIgnoreCase),
			[StoreLocation.CurrentUser] = new(StringComparer.OrdinalIgnoreCase)
		};

		public IReadOnlySet<string> ListDisallowedSha256(StoreLocation location) =>
			new HashSet<string>(_stores[location], StringComparer.OrdinalIgnoreCase);

		public void AddToDisallowed(StoreLocation location, byte[] rawDer) =>
			_stores[location].Add(X509CertificateHelper.ComputeSha256Hex(rawDer));

		public bool RemoveFromDisallowed(StoreLocation location, string sha256) =>
			_stores[location].Remove(sha256);
	}
}