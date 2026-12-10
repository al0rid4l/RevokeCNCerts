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
		var outcome = engine.ApplyDistrust(profileDir, [targetEntry], [], backup, baselineDir, "browser-firefox", isUserScope: true);
		Assert.Single(outcome.AddedSha256);
		Assert.Equal(targetCert.Sha256, outcome.AddedSha256[0]);
		Assert.Empty(outcome.ArchivedCerts);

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

		// No-op apply with zero delta succeeds even while browser is open.
		var noop = engine.ApplyDistrust(profileDir, [], [], backup, Path.Combine(_tempRoot, "base3"), "browser-firefox", isUserScope: true);
		Assert.Empty(noop.AddedSha256);
	}

	[Fact]
	public void PreExistingUserCertificateAndTrustArePreservedAcrossApplyAndRestore() {
		var profileDir = CreateSyntheticProfile("preexisting-cert", primaryPassword: "");
		var cert = EphemeralCertFactory.CreateRootCa("CN=Enterprise Local CA, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("ent-ca", "Enterprise Local CA", "Corp", cert, CertRegion.Cn, CertCategory.LocalCa, CertSeverity.Medium),
			X509CertificateHelper.FromX509Certificate2(cert.Certificate));

		// Pre-populate cert9.db with CKO_CERTIFICATE + trusted CKO_NSS_TRUST (C,, = 0xCE534358).
		var trustedCaBytes = new byte[] { 0xCE, 0x53, 0x43, 0x58 };
		var unknownBytes = new byte[] { 0xCE, 0x53, 0x43, 0x5B };
		var serialAsn1 = NssEngine.ExtractRawAsn1Serial(cert.RawDer, cert.Certificate.SerialNumberBytes.Span);
		using (var conn = new SqliteConnection($"Data Source={Path.Combine(profileDir, "cert9.db")};Pooling=False")) {
			conn.Open();
			using var cmd = conn.CreateCommand();
			cmd.CommandText = """
				INSERT INTO nssPublic (id, a0, a11, a81, a82) VALUES (2147483647, $ckoCert, $der, $issuer, $serial);
				INSERT INTO nssPublic (id, a0, a81, a82, ace536358, ace536359, ace53635a, ace53635b, ace536360)
				VALUES (10, $ckoTrust, $issuer, $serial, $trusted, $unknown, $unknown, $unknown, $stepUp);
				""";
			cmd.Parameters.AddWithValue("$ckoCert", new byte[] { 0, 0, 0, 1 });
			cmd.Parameters.AddWithValue("$ckoTrust", new byte[] { 0xCE, 0x53, 0x43, 0x53 });
			cmd.Parameters.AddWithValue("$der", cert.RawDer);
			cmd.Parameters.AddWithValue("$issuer", cert.Certificate.IssuerName.RawData);
			cmd.Parameters.AddWithValue("$serial", serialAsn1);
			cmd.Parameters.AddWithValue("$trusted", trustedCaBytes);
			cmd.Parameters.AddWithValue("$unknown", unknownBytes);
			cmd.Parameters.AddWithValue("$stepUp", new byte[] { 0 });
			cmd.ExecuteNonQuery();
		}

		var engine = new NssEngine(new FakeLockChecker(false), NoOpFileOwnershipRestorer.Instance);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var baselineDir = Path.Combine(_tempRoot, "base-preexist");

		var outcome = engine.ApplyDistrust(profileDir, [loaded], [], backup, baselineDir, "browser-firefox", isUserScope: true);
		Assert.Single(outcome.AddedSha256);
		Assert.Single(outcome.ArchivedCerts);
		Assert.Contains(cert.Sha256, NssEngine.ReadDistrustedCerts(profileDir).DistrustedSha256);

		// Logical restore must preserve CKO_CERTIFICATE and restore original trustedCaBytes (C,,) on CKO_NSS_TRUST!
		var owned = new AdapterLedgerEntry("browser-firefox", profileDir, outcome.AddedSha256, outcome.ArchivedCerts, TargetScope.User);
		engine.Restore(profileDir, owned, backup, baselineDir, rawBaseline: false, force: false, isUserScope: true);

		Assert.DoesNotContain(cert.Sha256, NssEngine.ReadDistrustedCerts(profileDir).DistrustedSha256);
		using (var conn = new SqliteConnection($"Data Source={Path.Combine(profileDir, "cert9.db")};Mode=ReadOnly;Pooling=False")) {
			conn.Open();
			using var certCmd = conn.CreateCommand();
			certCmd.CommandText = "SELECT COUNT(*) FROM nssPublic WHERE id = 2147483647;";
			Assert.Equal(1L, Convert.ToInt64(certCmd.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture));

			using var trustCmd = conn.CreateCommand();
			trustCmd.CommandText = "SELECT ace536358 FROM nssPublic WHERE id = 10;";
			var restoredTrust = (byte[]?)trustCmd.ExecuteScalar();
			Assert.Equal(trustedCaBytes, restoredTrust);
		}
	}

	[Fact]
	public void RawBaselineRestoreRemovesStaleWalAndShmSidecarFiles() {
		var profileDir = CreateSyntheticProfile("wal-cleanup", primaryPassword: "");
		var cert = EphemeralCertFactory.CreateRootCa("CN=WAL Test CA, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("wal-ca", "WAL Test CA", "Test", cert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cert.Certificate));

		var engine = new NssEngine(new FakeLockChecker(false), NoOpFileOwnershipRestorer.Instance);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var baselineDir = Path.Combine(_tempRoot, "base-wal");

		var outcome = engine.ApplyDistrust(profileDir, [loaded], [], backup, baselineDir, "browser-firefox", isUserScope: true);
		var walPath = Path.Combine(profileDir, "cert9.db-wal");
		var shmPath = Path.Combine(profileDir, "cert9.db-shm");
		File.WriteAllBytes(walPath, [1, 2, 3]);
		File.WriteAllBytes(shmPath, [4, 5, 6]);

		var owned = new AdapterLedgerEntry("browser-firefox", profileDir, outcome.AddedSha256, outcome.ArchivedCerts, TargetScope.User);
		engine.Restore(profileDir, owned, backup, baselineDir, rawBaseline: true, force: true, isUserScope: true);

		Assert.False(File.Exists(walPath));
		Assert.False(File.Exists(shmPath));
	}

	[Fact]
	public void RealMozillaNssCertutilValidatesSignedDistrustAndRejectsLeaf() {
		var requireRealNss = string.Equals(
			Environment.GetEnvironmentVariable("REVOKECNCERTS_REQUIRE_REAL_NSS"),
			"1",
			StringComparison.Ordinal);

		if (!OperatingSystem.IsLinux() || !File.Exists("/usr/bin/certutil")) {
			if (requireRealNss) {
				Assert.Fail("REVOKECNCERTS_REQUIRE_REAL_NSS=1 was set, but /usr/bin/certutil (libnss3-tools) is unavailable.");
			}

			return;
		}

		var profileDir = Path.Combine(_tempRoot, "real-nss-certutil");
		Directory.CreateDirectory(profileDir);
		var dbSpec = $"sql:{profileDir}";

		// Initialize a real Mozilla NSS SQLite profile (cert9.db + key4.db).
		var proc = RevokeCNCerts.Engines.Process.ProcessRunner.Instance;
		var init = proc.Run("/usr/bin/certutil", ["-N", "--empty-password", "-d", dbSpec]);
		Assert.True(init.ExitCode == 0, $"certutil -N failed: {init.StdErr}");

		using var rootKey = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
		var rootCa = EphemeralCertFactory.CreateRootCa("CN=Real NSS Test CN Root, O=CFCA, C=CN", keyOverride: rootKey);
		var leaf = EphemeralCertFactory.CreateSignedTlsServerLeaf("CN=127.0.0.1", rootCa.Certificate);
		var rootPemPath = Path.Combine(_tempRoot, "nss-root.pem");
		var leafPemPath = Path.Combine(_tempRoot, "nss-leaf.pem");
		File.WriteAllText(rootPemPath, rootCa.Pem);
		File.WriteAllText(leafPemPath, leaf.Pem);

		// Import test root as trusted (CT,,) and leaf, then prove real NSS trusts the leaf before apply.
		var addRoot = proc.Run("/usr/bin/certutil", ["-A", "-n", "TestCNRoot", "-t", "CT,,", "-i", rootPemPath, "-d", dbSpec]);
		Assert.True(addRoot.ExitCode == 0, $"certutil -A root failed: {addRoot.StdErr}");
		var addLeaf = proc.Run("/usr/bin/certutil", ["-A", "-n", "TestLeaf", "-t", ",,", "-i", leafPemPath, "-d", dbSpec]);
		Assert.True(addLeaf.ExitCode == 0, $"certutil -A leaf failed: {addLeaf.StdErr}");

		var verifyBefore = proc.Run("/usr/bin/certutil", ["-V", "-u", "V", "-d", dbSpec, "-n", "TestLeaf"]);
		Assert.True(verifyBefore.ExitCode == 0, $"Expected leaf to be trusted before apply: {verifyBefore.StdOut} {verifyBefore.StdErr}");

		// Apply distrust via NssEngine (writes CKO_NSS_TRUST + key4.db PBMAC1 HMAC signatures).
		var loadedRoot = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("nss-cn-root", "Real NSS Test CN Root", "CFCA", rootCa, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(rootCa.Certificate));
		var engine = new NssEngine(new FakeLockChecker(false), NoOpFileOwnershipRestorer.Instance);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var baselineDir = Path.Combine(_tempRoot, "base-real-nss");

		var outcome = engine.ApplyDistrust(profileDir, [loadedRoot], [], backup, baselineDir, "browser-firefox", isUserScope: true);
		Assert.Single(outcome.AddedSha256);

		// Real Mozilla NSS certutil must verify our PBMAC1 HMAC signature and display explicit distrust (p,p,p).
		var listAfter = proc.Run("/usr/bin/certutil", ["-L", "-d", dbSpec]);
		Assert.True(listAfter.ExitCode == 0, $"certutil -L failed: {listAfter.StdErr}");
		Assert.True(
			listAfter.StdOut.Contains("p,p,p", StringComparison.Ordinal),
			$"Expected 'p,p,p' in certutil -L output, actual:\n{listAfter.StdOut}\nstderr:\n{listAfter.StdErr}");

		// Real Mozilla NSS certutil must now REJECT the leaf certificate.
		var verifyAfter = proc.Run("/usr/bin/certutil", ["-V", "-u", "V", "-d", dbSpec, "-n", "TestLeaf"]);
		Assert.False(verifyAfter.ExitCode == 0, $"Expected real NSS to reject leaf after distrust, but got: {verifyAfter.StdOut}");

		// Logical restore must bring back original CT,, trust so leaf verifies again.
		var owned = new AdapterLedgerEntry("browser-firefox", profileDir, outcome.AddedSha256, outcome.ArchivedCerts, TargetScope.User);
		engine.Restore(profileDir, owned, backup, baselineDir, rawBaseline: false, force: false, isUserScope: true);

		var verifyRestored = proc.Run("/usr/bin/certutil", ["-V", "-u", "V", "-d", dbSpec, "-n", "TestLeaf"]);
		if (verifyRestored.ExitCode != 0) {
			var listRestored = proc.Run("/usr/bin/certutil", ["-L", "-d", dbSpec]);
			var rowsDump = new List<string>();
			using var dbgConn = new SqliteConnection($"Data Source={Path.Combine(profileDir, "cert9.db")};Mode=ReadOnly;Pooling=False");
			dbgConn.Open();
			using var dbgCmd = dbgConn.CreateCommand();
			dbgCmd.CommandText = "SELECT id, hex(a0), hex(a62c), hex(a62d), hex(ace536358), hex(a635), hex(ace5363b4) FROM nssPublic;";
			using var dbgReader = dbgCmd.ExecuteReader();
			while (dbgReader.Read()) {
				rowsDump.Add(
					$"id={dbgReader.GetValue(0)} a0={dbgReader.GetValue(1)} a62c={dbgReader.GetValue(2)} a62d={dbgReader.GetValue(3)} ace536358={dbgReader.GetValue(4)} a635={dbgReader.GetValue(5)} ace5363b4={dbgReader.GetValue(6)}");
			}

			var archDump = string.Join("; ", outcome.ArchivedCerts.Select(a => $"{a.Alias}:{a.Sha256[..8]}:{a.Base64Der}"));
			Assert.Fail(
				$"Expected leaf trust to be restored after logical restore: {verifyRestored.StdOut} {verifyRestored.StdErr}\n"
				+ $"certutil -L after restore:\n{listRestored.StdOut}\n"
				+ $"archived: {archDump}\n"
				+ $"nssPublic:\n{string.Join('\n', rowsDump)}");
		}
	}

	[Fact]
	public void PreExistingTrustWithNegativeSqliteObjectIdIsUpdatedAndRestoredCleanly() {
		var profileDir = CreateSyntheticProfile("negative-id", primaryPassword: "");
		var cert = EphemeralCertFactory.CreateRootCa("CN=Negative ID Local CA, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("neg-ca", "Negative ID Local CA", "Corp", cert, CertRegion.Cn, CertCategory.LocalCa, CertSeverity.Medium),
			X509CertificateHelper.FromX509Certificate2(cert.Certificate));

		const long negativeCertId = -987654321L;
		const long negativeTrustId = -123456789L;
		var trustedCaBytes = new byte[] { 0xCE, 0x53, 0x43, 0x58 };
		var unknownBytes = new byte[] { 0xCE, 0x53, 0x43, 0x5B };
		var serialAsn1 = NssEngine.ExtractRawAsn1Serial(cert.RawDer, cert.Certificate.SerialNumberBytes.Span);

		using (var conn = new SqliteConnection($"Data Source={Path.Combine(profileDir, "cert9.db")};Pooling=False")) {
			conn.Open();
			using var cmd = conn.CreateCommand();
			cmd.CommandText = """
				INSERT INTO nssPublic (id, a0, a11, a81, a82) VALUES ($cid, $ckoCert, $der, $issuer, $serial);
				INSERT INTO nssPublic (id, a0, a81, a82, ace536358, ace536359, ace53635a, ace53635b, ace536360)
				VALUES ($tid, $ckoTrust, $issuer, $serial, $trusted, $unknown, $unknown, $unknown, $stepUp);
				""";
			cmd.Parameters.AddWithValue("$cid", negativeCertId);
			cmd.Parameters.AddWithValue("$tid", negativeTrustId);
			cmd.Parameters.AddWithValue("$ckoCert", new byte[] { 0, 0, 0, 1 });
			cmd.Parameters.AddWithValue("$ckoTrust", new byte[] { 0xCE, 0x53, 0x43, 0x53 });
			cmd.Parameters.AddWithValue("$der", cert.RawDer);
			cmd.Parameters.AddWithValue("$issuer", cert.Certificate.IssuerName.RawData);
			cmd.Parameters.AddWithValue("$serial", serialAsn1);
			cmd.Parameters.AddWithValue("$trusted", trustedCaBytes);
			cmd.Parameters.AddWithValue("$unknown", unknownBytes);
			cmd.Parameters.AddWithValue("$stepUp", new byte[] { 0 });
			cmd.ExecuteNonQuery();
		}

		var engine = new NssEngine(new FakeLockChecker(false), NoOpFileOwnershipRestorer.Instance);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var baselineDir = Path.Combine(_tempRoot, "base-neg");

		var outcome = engine.ApplyDistrust(profileDir, [loaded], [], backup, baselineDir, "browser-firefox", isUserScope: true);
		Assert.Single(outcome.AddedSha256);
		Assert.Single(outcome.ArchivedCerts);
		Assert.Contains(cert.Sha256, NssEngine.ReadDistrustedCerts(profileDir).DistrustedSha256);

		var owned = new AdapterLedgerEntry("browser-firefox", profileDir, outcome.AddedSha256, outcome.ArchivedCerts, TargetScope.User);
		engine.Restore(profileDir, owned, backup, baselineDir, rawBaseline: false, force: false, isUserScope: true);

		Assert.DoesNotContain(cert.Sha256, NssEngine.ReadDistrustedCerts(profileDir).DistrustedSha256);
		using (var conn = new SqliteConnection($"Data Source={Path.Combine(profileDir, "cert9.db")};Mode=ReadOnly;Pooling=False")) {
			conn.Open();
			using var trustCmd = conn.CreateCommand();
			trustCmd.CommandText = "SELECT ace536358 FROM nssPublic WHERE id = $tid;";
			trustCmd.Parameters.AddWithValue("$tid", negativeTrustId);
			var restoredTrust = (byte[]?)trustCmd.ExecuteScalar();
			Assert.Equal(trustedCaBytes, restoredTrust);
		}
	}

	[Fact]
	public void Pkcs11V32CkoTrustApplyAndRestoreRoundTrip() {
		var profileDir = CreateSyntheticProfile("pkcs11-v32", primaryPassword: "");
		using (var alter = new SqliteConnection($"Data Source={Path.Combine(profileDir, "cert9.db")};Pooling=False")) {
			alter.Open();
			using var cmd = alter.CreateCommand();
			cmd.CommandText = """
				ALTER TABLE nssPublic ADD COLUMN a8c;
				ALTER TABLE nssPublic ADD COLUMN a62c;
				ALTER TABLE nssPublic ADD COLUMN a62d;
				ALTER TABLE nssPublic ADD COLUMN a62e;
				ALTER TABLE nssPublic ADD COLUMN a62f;
				ALTER TABLE nssPublic ADD COLUMN a635;
				""";
			cmd.ExecuteNonQuery();
		}

		var cert = EphemeralCertFactory.CreateRootCa("CN=PKCS11 v32 Root CA, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("p11-ca", "PKCS11 v32 Root CA", "CFCA", cert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cert.Certificate));

		var trustAnchorBytes = new byte[] { 0x00, 0x00, 0x00, 0x02 };
		var unknownBytes = new byte[] { 0x00, 0x00, 0x00, 0x00 };
		var ckmSha1Bytes = new byte[] { 0x00, 0x00, 0x02, 0x20 };
		var serialAsn1 = NssEngine.ExtractRawAsn1Serial(cert.RawDer, cert.Certificate.SerialNumberBytes.Span);
		using (var conn = new SqliteConnection($"Data Source={Path.Combine(profileDir, "cert9.db")};Pooling=False")) {
			conn.Open();
			using var cmd = conn.CreateCommand();
			cmd.CommandText = """
				INSERT INTO nssPublic (id, a0, a11, a81, a82) VALUES (101, $ckoCert, $der, $issuer, $serial);
				INSERT INTO nssPublic (id, a0, a81, a82, a62c, a62d, a62e, a62f, a8c)
				VALUES (-202, $ckoPkcsTrust, $issuer, $serial, $anchor, $unknown, $unknown, $unknown, $alg);
				""";
			cmd.Parameters.AddWithValue("$ckoCert", new byte[] { 0, 0, 0, 1 });
			cmd.Parameters.AddWithValue("$ckoPkcsTrust", new byte[] { 0, 0, 0, 0x0B });
			cmd.Parameters.AddWithValue("$der", cert.RawDer);
			cmd.Parameters.AddWithValue("$issuer", cert.Certificate.IssuerName.RawData);
			cmd.Parameters.AddWithValue("$serial", serialAsn1);
			cmd.Parameters.AddWithValue("$anchor", trustAnchorBytes);
			cmd.Parameters.AddWithValue("$unknown", unknownBytes);
			cmd.Parameters.AddWithValue("$alg", ckmSha1Bytes);
			cmd.ExecuteNonQuery();
		}

		var engine = new NssEngine(new FakeLockChecker(false), NoOpFileOwnershipRestorer.Instance);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var baselineDir = Path.Combine(_tempRoot, "base-p11");

		var outcome = engine.ApplyDistrust(profileDir, [loaded], [], backup, baselineDir, "browser-firefox", isUserScope: true);
		Assert.Single(outcome.AddedSha256);
		Assert.Single(outcome.ArchivedCerts);
		Assert.Contains(cert.Sha256, NssEngine.ReadDistrustedCerts(profileDir).DistrustedSha256);

		var owned = new AdapterLedgerEntry("browser-firefox", profileDir, outcome.AddedSha256, outcome.ArchivedCerts, TargetScope.User);
		engine.Restore(profileDir, owned, backup, baselineDir, rawBaseline: false, force: false, isUserScope: true);

		Assert.DoesNotContain(cert.Sha256, NssEngine.ReadDistrustedCerts(profileDir).DistrustedSha256);
		using (var conn = new SqliteConnection($"Data Source={Path.Combine(profileDir, "cert9.db")};Mode=ReadOnly;Pooling=False")) {
			conn.Open();
			using var trustCmd = conn.CreateCommand();
			trustCmd.CommandText = "SELECT a62c FROM nssPublic WHERE id = -202;";
			var restored = (byte[]?)trustCmd.ExecuteScalar();
			Assert.Equal(trustAnchorBytes, restored);
		}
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