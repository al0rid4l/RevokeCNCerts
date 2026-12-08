using System.Security.Cryptography;
using System.Text;

using Microsoft.Data.Sqlite;

using RevokeCNCerts.Adapters.Browsers;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Nss;
using RevokeCNCerts.Tests.Engines;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Adapters;

public sealed class FirefoxAdapterTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_FfTests_" + Guid.NewGuid().ToString("N"));

	public FirefoxAdapterTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void FirefoxAdapterDiscoversUnlockedAndPrimaryPasswordLockedProfiles() {
		var ffRoot = Path.Combine(_tempRoot, "Firefox");
		var unlockedDir = CreateProfile(Path.Combine(ffRoot, "Profiles", "abc.default"), primaryPassword: "");
		var lockedDir = CreateProfile(Path.Combine(ffRoot, "Profiles", "xyz.work"), primaryPassword: "WorkPassword!");

		File.WriteAllText(
			Path.Combine(ffRoot, "profiles.ini"),
			"[Profile0]\nName=default\nIsRelative=1\nPath=Profiles/abc.default\n\n[Profile1]\nName=work\nIsRelative=1\nPath=Profiles/xyz.work\n",
			new UTF8Encoding(false));

		var root = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var codeSign = EphemeralCertFactory.CreateCodeSigningLeaf("CN=Win CS, C=CN");
		var rootLoaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(root.Certificate));
		var csLoaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("win-cs", "Win CS", "Co", codeSign, CertRegion.Cn, CertCategory.CodeSigning, CertSeverity.Medium, CodeSigningTier.Intrusive),
			X509CertificateHelper.FromX509Certificate2(codeSign.Certificate));
		var desired = new List<LoadedCertEntry> { rootLoaded, csLoaded };
		var bySha = desired.ToDictionary(static x => x.Metadata.Sha256, StringComparer.OrdinalIgnoreCase);

		var engine = new NssEngine(new FakeLockChecker(false), NoOpFileOwnershipRestorer.Instance);
		var adapter = new FirefoxAdapter(engine, [ffRoot]);
		var instances = adapter.Detect(TargetScope.All);
		Assert.Equal(2, instances.Count);

		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var baselineDir = Path.Combine(_tempRoot, "baseline");

		var unlockedInst = instances.Single(i => string.Equals(i.Location, unlockedDir, StringComparison.OrdinalIgnoreCase));
		var lockedInst = instances.Single(i => string.Equals(i.Location, lockedDir, StringComparison.OrdinalIgnoreCase));

		// Unlocked profile: applies ONLY TLS root (ignores code_signing) and verifies Protected.
		var owned = AdapterLedgerEntry.Empty(adapter.Id, unlockedInst.InstanceId, TargetScope.User);
		var plan = adapter.Plan(unlockedInst, desired, owned);
		Assert.Single(plan.ToAddSha256);
		Assert.Equal(root.Sha256, plan.ToAddSha256[0]);

		var apply = adapter.Apply(plan, bySha, backup, baselineDir, owned);
		Assert.True(apply.Succeeded);
		Assert.Equal(VerifyStatus.Protected, adapter.Verify(unlockedInst, desired).Status);

		// Primary-Password-locked profile: reports Unsupported(PrimaryPasswordLocked) and skips mutation cleanly.
		var lockedVerify = adapter.Verify(lockedInst, desired);
		Assert.Equal(VerifyStatus.Unsupported, lockedVerify.Status);
		Assert.Contains("PrimaryPasswordLocked", lockedVerify.Reason ?? "", StringComparison.Ordinal);

		var lockedPlan = adapter.Plan(lockedInst, desired, AdapterLedgerEntry.Empty(adapter.Id, lockedInst.InstanceId, TargetScope.User));
		var lockedApply = adapter.Apply(lockedPlan, bySha, backup, baselineDir, AdapterLedgerEntry.Empty(adapter.Id, lockedInst.InstanceId, TargetScope.User));
		Assert.True(lockedApply.Succeeded);
		Assert.Empty(lockedApply.AddedSha256);
	}

	[Fact]
	public void LinuxUserNssAdapterTargetsPkiNssdbAndRestoresCleanly() {
		var fakeHome = Path.Combine(_tempRoot, "home", "alice");
		var nssdb = CreateProfile(Path.Combine(fakeHome, ".pki", "nssdb"), primaryPassword: "");

		var root = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(root.Certificate));

		var engine = new NssEngine(new FakeLockChecker(false), NoOpFileOwnershipRestorer.Instance);
		var adapter = new LinuxUserNssAdapter(engine, userHomeOverride: fakeHome);
		var inst = Assert.Single(adapter.Detect(TargetScope.User));
		Assert.Equal(nssdb, inst.Location);

		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var baselineDir = Path.Combine(_tempRoot, "base-nss");
		var owned = AdapterLedgerEntry.Empty(adapter.Id, inst.InstanceId, TargetScope.User);
		var plan = adapter.Plan(inst, [loaded], owned);
		var apply = adapter.Apply(
			plan,
			new Dictionary<string, LoadedCertEntry>(StringComparer.OrdinalIgnoreCase) { [root.Sha256] = loaded },
			backup,
			baselineDir,
			owned);
		Assert.True(apply.Succeeded);
		Assert.Equal(VerifyStatus.Protected, adapter.Verify(inst, [loaded]).Status);

		adapter.Restore(inst, new AdapterLedgerEntry(adapter.Id, inst.InstanceId, apply.AddedSha256, [], TargetScope.User), backup, baselineDir, false, false);
		Assert.Equal(VerifyStatus.Drifted, adapter.Verify(inst, [loaded]).Status);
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
}