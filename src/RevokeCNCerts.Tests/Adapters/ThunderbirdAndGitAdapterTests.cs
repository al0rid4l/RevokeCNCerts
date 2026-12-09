using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using Microsoft.Data.Sqlite;

using RevokeCNCerts.Adapters.Apps;
using RevokeCNCerts.Adapters.Runtimes;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Darwin;
using RevokeCNCerts.Engines.Linux;
using RevokeCNCerts.Engines.Nss;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Engines.Windows;
using RevokeCNCerts.Tests.Engines;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Adapters;

public sealed class ThunderbirdAndGitAdapterTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_TbGitTests_" + Guid.NewGuid().ToString("N"));

	public ThunderbirdAndGitAdapterTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void ThunderbirdAdapterManagesUnlockedProfileAndSkipsPrimaryPasswordLockedProfile() {
		var tbRoot = Path.Combine(_tempRoot, "Thunderbird");
		var unlocked = CreateProfile(Path.Combine(tbRoot, "Profiles", "mail.default"), primaryPassword: "");
		var locked = CreateProfile(Path.Combine(tbRoot, "Profiles", "corp.locked"), primaryPassword: "MailPassword!");
		File.WriteAllText(
			Path.Combine(tbRoot, "profiles.ini"),
			"[Profile0]\nName=default\nIsRelative=1\nPath=Profiles/mail.default\n\n[Profile1]\nName=corp\nIsRelative=1\nPath=Profiles/corp.locked\n",
			new UTF8Encoding(false));

		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate));
		var bySha = new Dictionary<string, LoadedCertEntry>(StringComparer.OrdinalIgnoreCase) { [cnRoot.Sha256] = loaded };

		var engine = new NssEngine(new FakeLockChecker(false), NoOpFileOwnershipRestorer.Instance);
		var adapter = new ThunderbirdAdapter(engine, [tbRoot]);

		var instances = adapter.Detect(TargetScope.All);
		Assert.Equal(2, instances.Count);
		Assert.All(instances, static i => Assert.StartsWith("Thunderbird Profile ", i.DisplayName, StringComparison.Ordinal));

		var unlockedInst = instances.Single(i => string.Equals(i.Location, unlocked, StringComparison.OrdinalIgnoreCase));
		var lockedInst = instances.Single(i => string.Equals(i.Location, locked, StringComparison.OrdinalIgnoreCase));
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var baselineDir = Path.Combine(_tempRoot, "base-tb");

		var owned = AdapterLedgerEntry.Empty(adapter.Id, unlockedInst.InstanceId, TargetScope.User);
		var apply = adapter.Apply(adapter.Plan(unlockedInst, [loaded], owned), bySha, backup, baselineDir, owned);
		Assert.True(apply.Succeeded);
		Assert.Equal(VerifyStatus.Protected, adapter.Verify(unlockedInst, [loaded]).Status);

		var lockedVerify = adapter.Verify(lockedInst, [loaded]);
		Assert.Equal(VerifyStatus.Unsupported, lockedVerify.Status);
		Assert.Contains("PrimaryPasswordLocked", lockedVerify.Reason ?? "", StringComparison.Ordinal);

		adapter.Restore(unlockedInst, new AdapterLedgerEntry(adapter.Id, unlockedInst.InstanceId, apply.AddedSha256, apply.ArchivedCerts, TargetScope.User), backup, baselineDir, false, false);
		Assert.Equal(VerifyStatus.Drifted, adapter.Verify(unlockedInst, [loaded]).Status);
	}

	[Fact]
	public void GitAdapterOnWindowsSetsSchannelArchivesPriorBackendVerifiesOsStoreAndRestores() {
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate));

		var winStore = new WindowsStoreEngineTests.InMemoryWindowsCertificateStore();
		var winEngine = new WindowsStoreEngine(winStore, DisallowedOnlyCodeSigningPolicyProvider.Instance);
		var osChecker = new OsTrustInheritanceChecker(
			winEngine,
			new MacOsTrustEngine(new FakeGitRunner()),
			new LinuxPkiEngine(new FakeGitRunner(), NoOpFileOwnershipRestorer.Instance),
			platformOverride: "windows");

		var gitRunner = new FakeGitRunner { GlobalBackend = "openssl" };
		var adapter = new GitAdapter(gitRunner, osChecker, new FakeLocator("git"), platformOverride: "windows");
		Assert.Equal(TargetMode.Mutating, adapter.Mode);

		var inst = Assert.Single(adapter.Detect(TargetScope.User));
		var owned = AdapterLedgerEntry.Empty(adapter.Id, inst.InstanceId, TargetScope.User);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);

		// Before apply: openssl -> Drifted
		Assert.Equal(VerifyStatus.Drifted, adapter.Verify(inst, [loaded]).Status);

		// Apply sets --global http.sslBackend schannel and archives "openssl"
		var apply = adapter.Apply(
			adapter.Plan(inst, [loaded], owned),
			new Dictionary<string, LoadedCertEntry>(StringComparer.OrdinalIgnoreCase) { [cnRoot.Sha256] = loaded },
			backup,
			Path.Combine(_tempRoot, "base-git"),
			owned);
		Assert.True(apply.Succeeded);
		Assert.Equal("schannel", gitRunner.GlobalBackend);

		// Even with schannel set, if Windows Disallowed is empty -> Drifted (no false sense of security!)
		Assert.Equal(VerifyStatus.Drifted, adapter.Verify(inst, [loaded]).Status);

		// Once Windows Disallowed contains cnRoot -> Protected!
		winStore.AddToDisallowed(StoreLocation.LocalMachine, cnRoot.RawDer);
		Assert.Equal(VerifyStatus.Protected, adapter.Verify(inst, [loaded]).Status);

		// Restore puts back archived "openssl"!
		adapter.Restore(inst, new AdapterLedgerEntry(adapter.Id, inst.InstanceId, apply.AddedSha256, apply.ArchivedCerts, TargetScope.User), backup, Path.Combine(_tempRoot, "base-git"), false, false);
		Assert.Equal("openssl", gitRunner.GlobalBackend);
	}

	[Fact]
	public void GitAdapterDoesNotUnsetPreExistingSchannelOnRestore() {
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root Pre, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate));

		var winStore = new WindowsStoreEngineTests.InMemoryWindowsCertificateStore();
		var osChecker = new OsTrustInheritanceChecker(
			new WindowsStoreEngine(winStore, DisallowedOnlyCodeSigningPolicyProvider.Instance),
			new MacOsTrustEngine(new FakeGitRunner()),
			new LinuxPkiEngine(new FakeGitRunner(), NoOpFileOwnershipRestorer.Instance),
			platformOverride: "windows");

		var gitRunner = new FakeGitRunner { GlobalBackend = "schannel" };
		var adapter = new GitAdapter(gitRunner, osChecker, new FakeLocator("git"), platformOverride: "windows");
		var inst = Assert.Single(adapter.Detect(TargetScope.User));
		var owned = AdapterLedgerEntry.Empty(adapter.Id, inst.InstanceId, TargetScope.User);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);

		var apply = adapter.Apply(
			adapter.Plan(inst, [loaded], owned),
			new Dictionary<string, LoadedCertEntry>(StringComparer.OrdinalIgnoreCase) { [cnRoot.Sha256] = loaded },
			backup,
			Path.Combine(_tempRoot, "base-pre"),
			owned);
		Assert.True(apply.Succeeded);
		Assert.Empty(apply.ArchivedCerts);

		adapter.Restore(inst, new AdapterLedgerEntry(adapter.Id, inst.InstanceId, apply.AddedSha256, apply.ArchivedCerts, TargetScope.User), backup, Path.Combine(_tempRoot, "base-pre"), false, false);
		Assert.Equal("schannel", gitRunner.GlobalBackend);
	}

	[Fact]
	public void GitAdapterUnsetsSchannelOnRestoreWhenWrittenFromUnset() {
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root Unset, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate));

		var osChecker = new OsTrustInheritanceChecker(
			new WindowsStoreEngine(new WindowsStoreEngineTests.InMemoryWindowsCertificateStore(), DisallowedOnlyCodeSigningPolicyProvider.Instance),
			new MacOsTrustEngine(new FakeGitRunner()),
			new LinuxPkiEngine(new FakeGitRunner(), NoOpFileOwnershipRestorer.Instance),
			platformOverride: "windows");

		var gitRunner = new FakeGitRunner();
		var adapter = new GitAdapter(gitRunner, osChecker, new FakeLocator("git"), platformOverride: "windows");
		var inst = Assert.Single(adapter.Detect(TargetScope.User));
		var owned = AdapterLedgerEntry.Empty(adapter.Id, inst.InstanceId, TargetScope.User);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);

		var apply = adapter.Apply(
			adapter.Plan(inst, [loaded], owned),
			new Dictionary<string, LoadedCertEntry>(StringComparer.OrdinalIgnoreCase) { [cnRoot.Sha256] = loaded },
			backup,
			Path.Combine(_tempRoot, "base-unset"),
			owned);
		Assert.True(apply.Succeeded);
		Assert.Equal("schannel", gitRunner.GlobalBackend);
		Assert.Contains(apply.ArchivedCerts, static a => a.Alias == "git:owned-schannel");

		adapter.Restore(inst, new AdapterLedgerEntry(adapter.Id, inst.InstanceId, apply.AddedSha256, apply.ArchivedCerts, TargetScope.User), backup, Path.Combine(_tempRoot, "base-unset"), false, false);
		Assert.Null(gitRunner.GlobalBackend);
	}

	[Fact]
	public void GitAdapterDetectsGlobalOpensslOverrideInAllScopeAndFailsInSystemScope() {
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root Override, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate));
		var bySha = new Dictionary<string, LoadedCertEntry>(StringComparer.OrdinalIgnoreCase) { [cnRoot.Sha256] = loaded };

		var osChecker = new OsTrustInheritanceChecker(
			new WindowsStoreEngine(new WindowsStoreEngineTests.InMemoryWindowsCertificateStore(), DisallowedOnlyCodeSigningPolicyProvider.Instance),
			new MacOsTrustEngine(new FakeGitRunner()),
			new LinuxPkiEngine(new FakeGitRunner(), NoOpFileOwnershipRestorer.Instance),
			platformOverride: "windows");

		var gitRunner = new FakeGitRunner { GlobalBackend = "openssl" };
		var adapter = new GitAdapter(gitRunner, osChecker, new FakeLocator("git"), platformOverride: "windows");
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);

		// TargetScope.All detects BOTH system and --global override instance!
		var allInstances = adapter.Detect(TargetScope.All);
		Assert.Equal(2, allInstances.Count);
		Assert.Contains(allInstances, static i => i.Scope == TargetScope.System);
		Assert.Contains(allInstances, static i => i.Scope == TargetScope.User);

		// Applying ONLY system scope while --global is still "openssl" MUST fail (effective config is still openssl)!
		var sysInst = Assert.Single(adapter.Detect(TargetScope.System));
		var owned = AdapterLedgerEntry.Empty(adapter.Id, sysInst.InstanceId, TargetScope.System);
		Assert.Throws<RevokeCNCerts.Core.Orchestration.AdapterOperationException>(() =>
			adapter.Apply(adapter.Plan(sysInst, [loaded], owned), bySha, backup, Path.Combine(_tempRoot, "base-ov"), owned));
	}

	[Fact]
	public void GitAdapterDetectsGitSslBackendEnvVarOverrideAsDrifted() {
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root Env, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate));
		var bySha = new Dictionary<string, LoadedCertEntry>(StringComparer.OrdinalIgnoreCase) { [cnRoot.Sha256] = loaded };

		var winStore = new WindowsStoreEngineTests.InMemoryWindowsCertificateStore();
		winStore.AddToDisallowed(StoreLocation.LocalMachine, cnRoot.RawDer);
		var osChecker = new OsTrustInheritanceChecker(
			new WindowsStoreEngine(winStore, DisallowedOnlyCodeSigningPolicyProvider.Instance),
			new MacOsTrustEngine(new FakeGitRunner()),
			new LinuxPkiEngine(new FakeGitRunner(), NoOpFileOwnershipRestorer.Instance),
			platformOverride: "windows");

		var gitRunner = new FakeGitRunner { GlobalBackend = "schannel" };
		var adapter = new GitAdapter(
			gitRunner,
			osChecker,
			new FakeLocator("git"),
			platformOverride: "windows",
			envVarReader: static name => name == "GIT_SSL_BACKEND" ? "openssl" : null);

		var inst = Assert.Single(adapter.Detect(TargetScope.User));
		var verify = adapter.Verify(inst, [loaded]);
		Assert.Equal(VerifyStatus.Drifted, verify.Status);
		Assert.Contains("GIT_SSL_BACKEND", verify.Reason ?? "", StringComparison.Ordinal);

		var owned = AdapterLedgerEntry.Empty(adapter.Id, inst.InstanceId, TargetScope.User);
		Assert.Throws<RevokeCNCerts.Core.Orchestration.AdapterOperationException>(() =>
			adapter.Apply(adapter.Plan(inst, [loaded], owned), bySha, new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance), Path.Combine(_tempRoot, "base-env"), owned));
	}

	[Fact]
	public void GitAdapterOnLinuxIsVerifyOnlyAndInspectsSystemPemBundle() {
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var legit = EphemeralCertFactory.CreateRootCa("CN=Legit Root, C=US");
		var bundlePath = Path.Combine(_tempRoot, "ca-certificates.crt");
		File.WriteAllText(bundlePath, legit.Pem);

		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate));

		var osChecker = new OsTrustInheritanceChecker(
			null,
			new MacOsTrustEngine(new FakeGitRunner()),
			new LinuxPkiEngine(new FakeGitRunner(), NoOpFileOwnershipRestorer.Instance),
			platformOverride: "linux",
			linuxBundlePathOverride: bundlePath);

		var adapter = new GitAdapter(new FakeGitRunner(), osChecker, new FakeLocator("git"), platformOverride: "linux");
		Assert.Equal(TargetMode.VerifyOnly, adapter.Mode);
		Assert.Empty(adapter.Detect(TargetScope.User));
		var inst = Assert.Single(adapter.Detect(TargetScope.All));
		Assert.Equal(VerifyStatus.Inherited, adapter.Verify(inst, [loaded]).Status);
	}

	private static string CreateProfile(string dir, string primaryPassword) {
		Directory.CreateDirectory(dir);
		NssKey4ReaderTests.CreateSyntheticPbes2Key4Db(
			Path.Combine(dir, "key4.db"),
			primaryPassword,
			RandomNumberGenerator.GetBytes(32),
			use14ByteNssIv: true);

		using var conn = new SqliteConnection($"Data Source={Path.Combine(dir, "cert9.db")};Pooling=False");
		conn.Open();
		using var cmd = conn.CreateCommand();
		cmd.CommandText = """
			CREATE TABLE nssPublic (
				id PRIMARY KEY UNIQUE ON CONFLICT ABORT,
				a0, a1, a2, a3, a11, a80, a81, a82, a101, a102, a170,
				ace536358, ace536359, ace53635a, ace53635b, ace536360, ace5363b4, ace5363b5
			);
			""";
		cmd.ExecuteNonQuery();
		return Path.GetFullPath(dir);
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed class FakeLockChecker(bool locked) : INssProfileLockChecker {
		public bool IsProfileLocked(string profileDir) => locked;
	}

	private sealed class FakeLocator(params string[] available) : IRuntimeExecutableLocator {
		private readonly HashSet<string> _avail = new(available, StringComparer.OrdinalIgnoreCase);
		public string? FindExecutable(params string[] commandNames) =>
			commandNames.FirstOrDefault(n => _avail.Contains(n));
	}

	private sealed class FakeGitRunner : IProcessRunner {
		public string? GlobalBackend { get; set; }
		public string? SystemBackend { get; set; }

		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) {
			if (args.Count >= 3 && args[0] == "config") {
				if (args[1] == "--get" && args[2] == "http.sslBackend") {
					var val = GlobalBackend ?? SystemBackend;
					return val is null ? new(1, "", "") : new(0, val + "\n", "");
				}

				var isGlobal = args[1] == "--global";
				if (args.Count >= 4 && args[2] == "--get" && args[3] == "http.sslBackend") {
					var val = isGlobal ? GlobalBackend : SystemBackend;
					return val is null ? new(1, "", "") : new(0, val + "\n", "");
				}

				if (args.Count >= 4 && args[2] == "--unset" && args[3] == "http.sslBackend") {
					if (isGlobal) {
						GlobalBackend = null;
					}
					else {
						SystemBackend = null;
					}

					return new(0, "", "");
				}

				if (args.Count >= 4 && args[2] == "http.sslBackend") {
					if (isGlobal) {
						GlobalBackend = args[3];
					}
					else {
						SystemBackend = args[3];
					}

					return new(0, "", "");
				}
			}

			return new(0, "", "");
		}
	}
}
