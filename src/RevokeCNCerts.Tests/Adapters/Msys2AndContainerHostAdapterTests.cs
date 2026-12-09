using System.ComponentModel;

using RevokeCNCerts.Adapters.Apps;
using RevokeCNCerts.Adapters.Runtimes;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Darwin;
using RevokeCNCerts.Engines.Linux;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Adapters;

public sealed class Msys2AndContainerHostAdapterTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_Msys2Tests_" + Guid.NewGuid().ToString("N"));

	public Msys2AndContainerHostAdapterTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void Msys2AdapterWritesP11KitBlacklistRunsUpdateCaTrustVerifiesAndRestores() {
		var msys2Root = Path.Combine(_tempRoot, "msys64");
		Directory.CreateDirectory(Path.Combine(msys2Root, "etc", "pki", "ca-trust", "source", "blacklist"));
		Directory.CreateDirectory(Path.Combine(msys2Root, "etc", "pki", "ca-trust", "extracted", "pem"));
		Directory.CreateDirectory(Path.Combine(msys2Root, "usr", "bin"));
		File.WriteAllText(Path.Combine(msys2Root, "usr", "bin", "bash.exe"), "");
		File.WriteAllText(Path.Combine(msys2Root, "usr", "bin", "update-ca-trust"), "");

		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=MSYS2 Test CN Root, C=CN");
		var legit = EphemeralCertFactory.CreateRootCa("CN=MSYS2 Test US Root, C=US");
		var bundlePath = Path.Combine(msys2Root, "etc", "pki", "ca-trust", "extracted", "pem", "tls-ca-bundle.pem");
		File.WriteAllText(bundlePath, cnRoot.Pem + legit.Pem);

		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "MSYS2 CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate));
		var bySha = new Dictionary<string, LoadedCertEntry>(StringComparer.OrdinalIgnoreCase) { [cnRoot.Sha256] = loaded };

		var runner = new FakeMsys2Runner(bundlePath, legit.Pem);
		var adapter = new Msys2Adapter(runner, NoOpFileOwnershipRestorer.Instance, [msys2Root], userHomeOverride: Path.Combine(_tempRoot, "otherhome"));

		var inst = Assert.Single(adapter.Detect(TargetScope.System));
		var owned = AdapterLedgerEntry.Empty(adapter.Id, inst.InstanceId, TargetScope.System);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);

		Assert.Equal(VerifyStatus.Drifted, adapter.Verify(inst, [loaded]).Status);

		var apply = adapter.Apply(adapter.Plan(inst, [loaded], owned), bySha, backup, Path.Combine(_tempRoot, "base"), owned);
		Assert.True(apply.Succeeded);
		Assert.Equal(1, runner.RefreshCount);
		var p11File = Path.Combine(msys2Root, "etc", "pki", "ca-trust", "source", "blacklist", $"revokecncerts-{cnRoot.Sha256}.p11-kit");
		Assert.True(File.Exists(p11File));
		Assert.Contains("x-distrusted: true", File.ReadAllText(p11File), StringComparison.Ordinal);
		Assert.Equal(VerifyStatus.Protected, adapter.Verify(inst, [loaded]).Status);

		adapter.Restore(inst, new AdapterLedgerEntry(adapter.Id, inst.InstanceId, apply.AddedSha256, [], TargetScope.System), backup, Path.Combine(_tempRoot, "base"), false, false);
		Assert.False(File.Exists(p11File));
		Assert.Equal(2, runner.RefreshCount);
		Assert.Equal("-c", runner.LastArgs[0]);
		Assert.Contains("PATH=/usr/local/bin:/usr/bin:/bin /usr/bin/update-ca-trust", runner.LastArgs[1], StringComparison.Ordinal);
	}

	[Fact]
	public void Msys2AdapterRollsBackNewlyWrittenBlacklistFilesOnWin32Exception() {
		var msys2Root = Path.Combine(_tempRoot, "msys64-fail");
		Directory.CreateDirectory(Path.Combine(msys2Root, "etc", "pki", "ca-trust", "source", "blacklist"));
		Directory.CreateDirectory(Path.Combine(msys2Root, "etc", "pki", "ca-trust", "extracted", "pem"));
		Directory.CreateDirectory(Path.Combine(msys2Root, "usr", "bin"));
		File.WriteAllText(Path.Combine(msys2Root, "usr", "bin", "bash.exe"), "");
		File.WriteAllText(Path.Combine(msys2Root, "usr", "bin", "update-ca-trust"), "");

		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=MSYS2 Rollback Root, C=CN");
		File.WriteAllText(Path.Combine(msys2Root, "etc", "pki", "ca-trust", "extracted", "pem", "tls-ca-bundle.pem"), cnRoot.Pem);

		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "MSYS2 CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate));
		var bySha = new Dictionary<string, LoadedCertEntry>(StringComparer.OrdinalIgnoreCase) { [cnRoot.Sha256] = loaded };

		var adapter = new Msys2Adapter(new ThrowingMsys2Runner(), NoOpFileOwnershipRestorer.Instance, [msys2Root], userHomeOverride: Path.Combine(_tempRoot, "otherhome"));
		var inst = Assert.Single(adapter.Detect(TargetScope.System));
		var owned = AdapterLedgerEntry.Empty(adapter.Id, inst.InstanceId, TargetScope.System);

		Assert.Throws<AdapterOperationException>(() =>
			adapter.Apply(adapter.Plan(inst, [loaded], owned), bySha, new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance), Path.Combine(_tempRoot, "base-rb"), owned));

		var p11File = Path.Combine(msys2Root, "etc", "pki", "ca-trust", "source", "blacklist", $"revokecncerts-{cnRoot.Sha256}.p11-kit");
		Assert.False(File.Exists(p11File));
	}

	[Fact]
	public void Msys2AdapterReportsDriftedOnCorruptOrEmptyBundleAndHealsOnApply() {
		var msys2Root = Path.Combine(_tempRoot, "msys64-corrupt");
		Directory.CreateDirectory(Path.Combine(msys2Root, "etc", "pki", "ca-trust", "source", "blacklist"));
		Directory.CreateDirectory(Path.Combine(msys2Root, "etc", "pki", "ca-trust", "extracted", "pem"));
		Directory.CreateDirectory(Path.Combine(msys2Root, "usr", "bin"));
		File.WriteAllText(Path.Combine(msys2Root, "usr", "bin", "bash.exe"), "");
		File.WriteAllText(Path.Combine(msys2Root, "usr", "bin", "update-ca-trust"), "");

		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=MSYS2 Corrupt Test Root, C=CN");
		var legit = EphemeralCertFactory.CreateRootCa("CN=MSYS2 Corrupt Test US Root, C=US");
		var bundlePath = Path.Combine(msys2Root, "etc", "pki", "ca-trust", "extracted", "pem", "tls-ca-bundle.pem");
		File.WriteAllText(bundlePath, ""); // Empty / corrupt bundle!

		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "MSYS2 CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate));
		var bySha = new Dictionary<string, LoadedCertEntry>(StringComparer.OrdinalIgnoreCase) { [cnRoot.Sha256] = loaded };

		var runner = new FakeMsys2Runner(bundlePath, legit.Pem);
		var engine = new LinuxPkiEngine(runner, NoOpFileOwnershipRestorer.Instance, msys2Root);
		engine.WriteP11KitDistrust(loaded, LinuxDistroTrustKind.P11KitRedHat);

		var adapter = new Msys2Adapter(runner, NoOpFileOwnershipRestorer.Instance, [msys2Root], userHomeOverride: Path.Combine(_tempRoot, "otherhome"));
		var inst = Assert.Single(adapter.Detect(TargetScope.System));

		// Even though .p11-kit file exists, empty/corrupt tls-ca-bundle.pem MUST report Drifted!
		Assert.Equal(VerifyStatus.Drifted, adapter.Verify(inst, [loaded]).Status);

		// Plan & Apply heals the corrupt bundle via update-ca-trust!
		var owned = new AdapterLedgerEntry(adapter.Id, inst.InstanceId, [cnRoot.Sha256], [], TargetScope.System);
		var apply = adapter.Apply(adapter.Plan(inst, [loaded], owned), bySha, new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance), Path.Combine(_tempRoot, "base-heal"), owned);
		Assert.True(apply.Succeeded);
		Assert.Equal(1, runner.RefreshCount);
		Assert.Equal(VerifyStatus.Protected, adapter.Verify(inst, [loaded]).Status);
	}

	[Fact]
	public void Msys2AdapterDiscoversAndRefreshesMinGwUcrt64Subsystem() {
		var msys2Root = Path.Combine(_tempRoot, "msys64-subsys");
		var ucrt64Root = Path.Combine(msys2Root, "ucrt64");
		Directory.CreateDirectory(Path.Combine(msys2Root, "etc", "pki", "ca-trust", "source", "blacklist"));
		Directory.CreateDirectory(Path.Combine(msys2Root, "etc", "pki", "ca-trust", "extracted", "pem"));
		Directory.CreateDirectory(Path.Combine(msys2Root, "usr", "bin"));
		File.WriteAllText(Path.Combine(msys2Root, "usr", "bin", "bash.exe"), "");
		File.WriteAllText(Path.Combine(msys2Root, "usr", "bin", "update-ca-trust"), "");

		Directory.CreateDirectory(Path.Combine(ucrt64Root, "etc", "pki", "ca-trust", "source", "blacklist"));
		Directory.CreateDirectory(Path.Combine(ucrt64Root, "etc", "pki", "ca-trust", "extracted", "pem"));
		Directory.CreateDirectory(Path.Combine(ucrt64Root, "bin"));
		File.WriteAllText(Path.Combine(ucrt64Root, "bin", "update-ca-trust"), "");

		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=MSYS2 UCRT64 CN Root, C=CN");
		var legit = EphemeralCertFactory.CreateRootCa("CN=MSYS2 UCRT64 US Root, C=US");
		var rootBundle = Path.Combine(msys2Root, "etc", "pki", "ca-trust", "extracted", "pem", "tls-ca-bundle.pem");
		var ucrtBundle = Path.Combine(ucrt64Root, "etc", "pki", "ca-trust", "extracted", "pem", "tls-ca-bundle.pem");
		File.WriteAllText(rootBundle, cnRoot.Pem + legit.Pem);
		File.WriteAllText(ucrtBundle, cnRoot.Pem + legit.Pem);

		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "MSYS2 CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate));
		var bySha = new Dictionary<string, LoadedCertEntry>(StringComparer.OrdinalIgnoreCase) { [cnRoot.Sha256] = loaded };

		var runner = new FakeMsys2Runner(ucrtBundle, legit.Pem);
		var adapter = new Msys2Adapter(runner, NoOpFileOwnershipRestorer.Instance, [msys2Root], userHomeOverride: Path.Combine(_tempRoot, "otherhome"));

		var instances = adapter.Detect(TargetScope.System);
		Assert.Equal(2, instances.Count);
		var ucrtInst = Assert.Single(instances, i => string.Equals(i.Location, Path.GetFullPath(ucrt64Root), StringComparison.OrdinalIgnoreCase));

		var owned = AdapterLedgerEntry.Empty(adapter.Id, ucrtInst.InstanceId, TargetScope.System);
		var apply = adapter.Apply(adapter.Plan(ucrtInst, [loaded], owned), bySha, new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance), Path.Combine(_tempRoot, "base-ucrt"), owned);
		Assert.True(apply.Succeeded);
		Assert.Equal("-c", runner.LastArgs[0]);
		Assert.Contains("PATH=/ucrt64/bin:/usr/local/bin:/usr/bin:/bin /ucrt64/bin/update-ca-trust", runner.LastArgs[1], StringComparison.Ordinal);
		Assert.Equal(VerifyStatus.Protected, adapter.Verify(ucrtInst, [loaded]).Status);
	}

	[Fact]
	public void DockerAndFlatpakHostAdaptersAuditLinuxHostBundleWithExplicitExclusions() {
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var cross = EphemeralCertFactory.CreateRootCa("CN=CN Cross, C=CN");
		var legit = EphemeralCertFactory.CreateRootCa("CN=Legit Root, C=US");
		var bundlePath = Path.Combine(_tempRoot, "ca-certificates.crt");
		File.WriteAllText(bundlePath, legit.Pem);

		var desired = new List<LoadedCertEntry> {
			new(EphemeralCertFactory.CreateEntry("r1", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
				X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate)),
			new(EphemeralCertFactory.CreateEntry("c1", "CN Cross", "CFCA", cross, CertRegion.Cn, CertCategory.CrossSignedCa, CertSeverity.High),
				X509CertificateHelper.FromX509Certificate2(cross.Certificate))
		};

		var checker = new OsTrustInheritanceChecker(
			null,
			new MacOsTrustEngine(new FakeMsys2Runner(bundlePath, legit.Pem)),
			new LinuxPkiEngine(new FakeMsys2Runner(bundlePath, legit.Pem), NoOpFileOwnershipRestorer.Instance),
			platformOverride: "linux",
			linuxBundlePathOverride: bundlePath);

		var adapters = ContainerHostAdapter.CreateStandardSet(checker, new FakeLocator("docker", "flatpak"));
		Assert.Equal(2, adapters.Count);

		foreach (var adapter in adapters) {
			Assert.Equal(["linux"], adapter.SupportedPlatforms);
			Assert.Empty(adapter.Detect(TargetScope.User));
			var inst = Assert.Single(adapter.Detect(TargetScope.All));
			var verify = adapter.Verify(inst, desired);
			Assert.Equal(VerifyStatus.PartiallyProtected, verify.Status);
			Assert.Contains("excluded", verify.Reason ?? "", StringComparison.OrdinalIgnoreCase);
		}
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed class FakeMsys2Runner(string bundlePath, string cleanPem) : IProcessRunner {
		public int RefreshCount { get; private set; }
		public IReadOnlyList<string> LastArgs { get; private set; } = [];

		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) {
			RefreshCount++;
			LastArgs = args;
			// Simulate update-ca-trust rebuilding tls-ca-bundle.pem without blacklisted CN root.
			File.WriteAllText(bundlePath, cleanPem);
			return new(0, "", "");
		}
	}

	private sealed class ThrowingMsys2Runner : IProcessRunner {
		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) =>
			throw new Win32Exception("Simulated bash.exe launch failure");
	}

	private sealed class FakeLocator(params string[] available) : IRuntimeExecutableLocator {
		private readonly HashSet<string> _avail = new(available, StringComparer.OrdinalIgnoreCase);
		public string? FindExecutable(params string[] commandNames) =>
			commandNames.FirstOrDefault(n => _avail.Contains(n));
	}
}
