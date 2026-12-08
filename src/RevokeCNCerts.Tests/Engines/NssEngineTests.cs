using Microsoft.Data.Sqlite;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Nss;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Engines;

public sealed class NssEngineTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_NssTests_" + Guid.NewGuid().ToString("N"));

	public NssEngineTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void ApplyDistrustWritesCertTrustAndValidPbmac1SignaturesAndRestoresCleanly() {
		var profileDir = CreateSyntheticProfile("unlocked", primaryPassword: "");
		var targetCert = EphemeralCertFactory.CreateRootCa("CN=Test CN Root, O=CFCA, C=CN");
		var preExistingCert = EphemeralCertFactory.CreateRootCa("CN=PreExisting User Distrust, C=US");

		var targetEntry = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "Test CN Root", "CFCA", targetCert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(targetCert.Certificate));
		var preEntry = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("pre-user", "PreExisting", "User", preExistingCert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(preExistingCert.Certificate));

		var ownership = new RecordingOwnershipRestorer();
		var engine = new NssEngine(new FakeLockChecker(false), ownership);
		var backup = new BaselineBackupManager(ownership);
		var baselineDir = Path.Combine(_tempRoot, "baseline");

		// Pre-populate a user-owned distrust entry before RevokeCNCerts runs.
		_ = engine.ApplyDistrust(profileDir, [preEntry], [], backup, baselineDir, "pre", isUserScope: true);

		// Now apply RevokeCNCerts entry.
		var added = engine.ApplyDistrust(profileDir, [targetEntry], [], backup, baselineDir, "browser-firefox", isUserScope: true);
		Assert.Single(added);
		Assert.Equal(targetCert.Sha256, added[0]);

		// Verify read-back recognizes both distrusted certs AND validates PBMAC1 signatures in key4.db!
		var state = NssEngine.ReadDistrustedCerts(profileDir);
		Assert.Equal(NssKeyStatus.Unlocked, state.KeyStatus);
		Assert.Contains(targetCert.Sha256, state.DistrustedSha256);
		Assert.Contains(preExistingCert.Sha256, state.DistrustedSha256);
		Assert.Contains(Path.Combine(profileDir, "cert9.db"), ownership.Paths);
		Assert.Contains(Path.Combine(profileDir, "key4.db"), ownership.Paths);

		// Verify key4.db metaData contains all 7 PBMAC1 sig_cert_* rows per trust object (14 total).
		using (var kconn = new SqliteConnection($"Data Source={Path.Combine(profileDir, "key4.db")};Mode=ReadOnly;Pooling=False")) {
			kconn.Open();
			using var cmd = kconn.CreateCommand();
			cmd.CommandText = "SELECT COUNT(*) FROM metaData WHERE id LIKE 'sig_cert_%';";
			var sigCount = Convert.ToInt32(cmd.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture);
			Assert.Equal(14, sigCount);
		}

		// Logical restore removes ONLY RevokeCNCerts-owned targetCert and preserves preExistingCert!
		var owned = new AdapterLedgerEntry("browser-firefox", profileDir, [targetCert.Sha256], [], TargetScope.User);
		engine.Restore(profileDir, owned, backup, baselineDir, rawBaseline: false, force: false, isUserScope: true);

		var afterRestore = NssEngine.ReadDistrustedCerts(profileDir);
		Assert.DoesNotContain(targetCert.Sha256, afterRestore.DistrustedSha256);
		Assert.Contains(preExistingCert.Sha256, afterRestore.DistrustedSha256);
	}

	[Fact]
	public void PrimaryPasswordLockedProfileReportsLockedAndRefusesMutation() {
		var profileDir = CreateSyntheticProfile("locked-pw", primaryPassword: "SecretPassword!");
		var cert = EphemeralCertFactory.CreateRootCa("CN=Test CN Root, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", cert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cert.Certificate));

		var engine = new NssEngine(new FakeLockChecker(false), NoOpFileOwnershipRestorer.Instance);
		var state = NssEngine.ReadDistrustedCerts(profileDir);
		Assert.Equal(NssKeyStatus.PrimaryPasswordLocked, state.KeyStatus);

		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		Assert.Throws<AdapterOperationException>(() =>
			engine.ApplyDistrust(profileDir, [loaded], [], backup, Path.Combine(_tempRoot, "base2"), "browser-firefox", isUserScope: true));
	}

	[Fact]
	public void RunningBrowserLockRefusesWritesWithoutTouchingSqlite() {
		var profileDir = CreateSyntheticProfile("running-lock", primaryPassword: "");
		var cert = EphemeralCertFactory.CreateRootCa("CN=Test CN Root, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", cert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cert.Certificate));

		var engine = new NssEngine(new FakeLockChecker(true), NoOpFileOwnershipRestorer.Instance);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);

		var ex = Assert.Throws<AdapterOperationException>(() =>
			engine.ApplyDistrust(profileDir, [loaded], [], backup, Path.Combine(_tempRoot, "base3"), "browser-firefox", isUserScope: true));
		Assert.Contains("locked", ex.Message, StringComparison.OrdinalIgnoreCase);

		Assert.Empty(NssEngine.ReadDistrustedCerts(profileDir).DistrustedSha256);
	}

	private string CreateSyntheticProfile(string name, string primaryPassword) {
		var dir = Path.Combine(_tempRoot, name);
		Directory.CreateDirectory(dir);
		NssKey4ReaderTests.CreateSyntheticPbes2Key4Db(
			Path.Combine(dir, "key4.db"),
			primaryPassword,
			System.Security.Cryptography.RandomNumberGenerator.GetBytes(32),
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
		return dir;
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed class FakeLockChecker(bool isLocked) : INssProfileLockChecker {
		public bool IsProfileLocked(string profileDir) => isLocked;
	}

	private sealed class RecordingOwnershipRestorer : IFileOwnershipRestorer {
		public List<string> Paths { get; } = [];
		public void RestoreUserOwnershipIfSudo(string path) => Paths.Add(path);
	}
}