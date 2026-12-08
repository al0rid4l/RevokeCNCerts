using System.Security.Cryptography.X509Certificates;

using RevokeCNCerts.Adapters.Runtimes;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Darwin;
using RevokeCNCerts.Engines.Linux;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Engines.Windows;
using RevokeCNCerts.Tests.Engines;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Adapters;

public sealed class VerifyOnlyRuntimeAdaptersTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_VerifyOnlyRtTests_" + Guid.NewGuid().ToString("N"));

	public VerifyOnlyRuntimeAdaptersTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void DotNetGoHaskellRustCppInheritWindowsDisallowedWithStaticCaveats() {
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate));

		var winStore = new WindowsStoreEngineTests.InMemoryWindowsCertificateStore();
		var winEngine = new WindowsStoreEngine(winStore, DisallowedOnlyCodeSigningPolicyProvider.Instance);
		var checker = new OsTrustInheritanceChecker(
			winEngine,
			new MacOsTrustEngine(new DummyProcessRunner()),
			new LinuxPkiEngine(new DummyProcessRunner(), NoOpFileOwnershipRestorer.Instance),
			platformOverride: "windows");

		var locator = new FakeLocator("dotnet", "go", "ghc", "zig", "rustc", "openssl");
		var adapters = OsInheritedRuntimeAdapter.CreateStandardSet(checker, locator);
		Assert.Equal(6, adapters.Count);

		// Before OS Disallowed populated: dotnet/go/haskell/rust/cpp -> Drifted; zig -> Unsupported (ignores Disallowed!)
		foreach (var adapter in adapters) {
			var inst = Assert.Single(adapter.Detect(TargetScope.All));
			Assert.Empty(adapter.Detect(TargetScope.User));
			var before = adapter.Verify(inst, [loaded]);
			if (adapter.Id == OsInheritedRuntimeAdapter.ZigId) {
				Assert.Equal(VerifyStatus.Unsupported, before.Status);
				Assert.Contains("Disallowed", before.Reason ?? "", StringComparison.Ordinal);
			}
			else {
				Assert.Equal(VerifyStatus.Drifted, before.Status);
			}
		}

		// After OS Disallowed populated: dotnet/go/haskell/rust/cpp -> Inherited; zig STILL Unsupported!
		winStore.AddToDisallowed(StoreLocation.LocalMachine, cnRoot.RawDer);
		foreach (var adapter in adapters) {
			var inst = Assert.Single(adapter.Detect(TargetScope.All));
			var after = adapter.Verify(inst, [loaded]);
			if (adapter.Id == OsInheritedRuntimeAdapter.ZigId) {
				Assert.Equal(VerifyStatus.Unsupported, after.Status);
			}
			else {
				Assert.Equal(VerifyStatus.Inherited, after.Status);
				if (adapter.Id == OsInheritedRuntimeAdapter.RustNativeId) {
					Assert.Contains("webpki-roots", after.Reason ?? "", StringComparison.Ordinal);
				}
			}
		}
	}

	[Fact]
	public void ZigAdapterIsUnsupportedOnMacOsAndChecksSystemBundleOnLinux() {
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var cross = EphemeralCertFactory.CreateRootCa("CN=CN Cross, C=CN");
		var legit = EphemeralCertFactory.CreateRootCa("CN=Legit Root, C=US");

		var desired = new List<LoadedCertEntry> {
			new(EphemeralCertFactory.CreateEntry("r1", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
				X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate)),
			new(EphemeralCertFactory.CreateEntry("c1", "CN Cross", "CFCA", cross, CertRegion.Cn, CertCategory.CrossSignedCa, CertSeverity.High),
				X509CertificateHelper.FromX509Certificate2(cross.Certificate))
		};

		var macChecker = new OsTrustInheritanceChecker(
			null,
			new MacOsTrustEngine(new DummyProcessRunner()),
			new LinuxPkiEngine(new DummyProcessRunner(), NoOpFileOwnershipRestorer.Instance),
			platformOverride: "macos");
		var zigMac = new OsInheritedRuntimeAdapter(
			OsInheritedRuntimeAdapter.ZigId,
			"Zig",
			["zig"],
			macChecker,
			new FakeLocator("zig"),
			"caveat",
			zigStdlibMode: true);
		var macInst = Assert.Single(zigMac.Detect(TargetScope.All));
		Assert.Equal(VerifyStatus.Unsupported, zigMac.Verify(macInst, desired).Status);

		// On Linux, Zig rescanLinux reads the system PEM bundle (PositiveTrustOnly).
		var linuxBundle = Path.Combine(_tempRoot, "ca-certificates.crt");
		File.WriteAllText(linuxBundle, cnRoot.Pem + legit.Pem);

		var linuxChecker = new OsTrustInheritanceChecker(
			null,
			new MacOsTrustEngine(new DummyProcessRunner()),
			new LinuxPkiEngine(new DummyProcessRunner(), NoOpFileOwnershipRestorer.Instance),
			platformOverride: "linux");
		var zigLinux = new OsInheritedRuntimeAdapter(
			OsInheritedRuntimeAdapter.ZigId,
			"Zig",
			["zig"],
			linuxChecker,
			new FakeLocator("zig"),
			"caveat",
			zigStdlibMode: true,
			linuxBundlePathOverride: linuxBundle);
		var linuxInst = Assert.Single(zigLinux.Detect(TargetScope.All));

		Assert.Equal(VerifyStatus.Drifted, zigLinux.Verify(linuxInst, desired).Status);

		File.WriteAllText(linuxBundle, legit.Pem);
		Assert.Equal(VerifyStatus.PartiallyProtected, zigLinux.Verify(linuxInst, desired).Status);
	}

	[Fact]
	public void LinuxP11KitRuntimeInheritanceChecksExtractedPemBundleAndReportsPartiallyProtectedForNonRoots() {
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var cross = EphemeralCertFactory.CreateRootCa("CN=CN Cross, C=CN");
		var legit = EphemeralCertFactory.CreateRootCa("CN=Legit Root, C=US");

		var desired = new List<LoadedCertEntry> {
			new(EphemeralCertFactory.CreateEntry("r1", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
				X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate)),
			new(EphemeralCertFactory.CreateEntry("c1", "CN Cross", "CFCA", cross, CertRegion.Cn, CertCategory.CrossSignedCa, CertSeverity.High),
				X509CertificateHelper.FromX509Certificate2(cross.Certificate))
		};

		// Simulate Fedora p11-kit root layout where extracted PEM has removed cnRoot, leaving legit.
		var fakeRoot = Path.Combine(_tempRoot, "fedora-root");
		Directory.CreateDirectory(Path.Combine(fakeRoot, "etc", "pki", "ca-trust", "source", "blacklist"));
		var extractedPem = Path.Combine(_tempRoot, "tls-ca-bundle.pem");
		File.WriteAllText(extractedPem, legit.Pem);

		var checker = new OsTrustInheritanceChecker(
			null,
			new MacOsTrustEngine(new DummyProcessRunner()),
			new LinuxPkiEngine(new DummyProcessRunner(), NoOpFileOwnershipRestorer.Instance, fakeRoot),
			platformOverride: "linux",
			linuxBundlePathOverride: extractedPem);

		var goAdapter = OsInheritedRuntimeAdapter.CreateStandardSet(checker, new FakeLocator("go"))
			.Single(static a => a.Id == OsInheritedRuntimeAdapter.GoId);
		var inst = Assert.Single(goAdapter.Detect(TargetScope.All));

		// Even on p11-kit Linux, Go reads the extracted flat PEM bundle -> MUST report PartiallyProtected (NOT Inherited!)
		var verify = goAdapter.Verify(inst, desired);
		Assert.Equal(VerifyStatus.PartiallyProtected, verify.Status);
		Assert.Equal([cross.Sha256], verify.UnsupportedSha256);
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed class FakeLocator(params string[] available) : IRuntimeExecutableLocator {
		private readonly HashSet<string> _avail = new(available, StringComparer.OrdinalIgnoreCase);
		public string? FindExecutable(params string[] commandNames) =>
			commandNames.FirstOrDefault(n => _avail.Contains(n));
	}

	private sealed class DummyProcessRunner : IProcessRunner {
		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) => new(0, "", "");
	}
}
