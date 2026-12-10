using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using Microsoft.Data.Sqlite;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;

namespace RevokeCNCerts.Engines.Nss;

public sealed record NssReadState(
	NssKeyStatus KeyStatus,
	IReadOnlySet<string> DistrustedSha256,
	string? Reason = null);

public sealed record NssApplyOutcome(
	IReadOnlyList<string> AddedSha256,
	IReadOnlyList<ArchivedCert> ArchivedCerts);

public sealed class NssEngine(
	INssProfileLockChecker lockChecker,
	IFileOwnershipRestorer ownershipRestorer) {
	private const string AliasPreExistingCert = "nss-preexisting-cert";
	private const string AliasPreExistingTrust = "nss-preexisting-trust";
	private const string AliasPreExistingPkcs11Trust = "nss-preexisting-pkcs11-trust";

	private const uint CkoCertificate = 0x00000001;
	private const uint CkoTrust = 0x0000000B;
	private const uint CkoNssTrust = 0xCE534353;
	private const uint CktPkcsTrustUnknown = 0x00000000;
	private const uint CktPkcsNotTrusted = 0x00000003;
	private const uint CktNssNotTrusted = 0xCE53435A;
	private const uint CktNssTrustUnknown = 0xCE53435B;
	private const uint CkmSha1 = 0x00000220;
	private const uint CkmSha256 = 0x00000250;

	// PKCS#11 v3.2 standard trust attributes (NSS 3.98+ / Firefox 130+)
	private const uint CkaNameHashAlgorithm = 0x0000008C;
	private const uint CkaPkcsTrustServerAuth = 0x0000062C;
	private const uint CkaPkcsTrustClientAuth = 0x0000062D;
	private const uint CkaPkcsTrustCodeSigning = 0x0000062E;
	private const uint CkaPkcsTrustEmailProtection = 0x0000062F;
	private const uint CkaHashOfCertificate = 0x00000635;

	// Legacy NSS vendor trust attributes (NSS <= 3.97 / compatibility)
	private const uint CkaTrustServerAuth = 0xCE536358;
	private const uint CkaTrustEmailProtection = 0xCE536359;
	private const uint CkaTrustCodeSigning = 0xCE53635A;
	private const uint CkaTrustClientAuth = 0xCE53635B;
	private const uint CkaTrustStepUpApproved = 0xCE536360;
	private const uint CkaCertSha1Hash = 0xCE5363B4;
	private const uint CkaCertMd5Hash = 0xCE5363B5;

	private const uint MinObjectId = 0x10000001u;
	private const uint MaxObjectId = 0x7FFFFFFEu;

	private static readonly byte[] CkoCertBytes = ToBigEndian4(CkoCertificate);
	private static readonly byte[] CkoPkcsTrustBytes = ToBigEndian4(CkoTrust);
	private static readonly byte[] CkoTrustBytes = ToBigEndian4(CkoNssTrust);
	private static readonly byte[] CktPkcsTrustUnknownBytes = ToBigEndian4(CktPkcsTrustUnknown);
	private static readonly byte[] CktPkcsNotTrustedBytes = ToBigEndian4(CktPkcsNotTrusted);
	private static readonly byte[] CktNotTrustedBytes = ToBigEndian4(CktNssNotTrusted);
	private static readonly byte[] CktNssUnknownBytes = ToBigEndian4(CktNssTrustUnknown);
	private static readonly byte[] CkmSha1Bytes = ToBigEndian4(CkmSha1);
	private static readonly byte[] CkmSha256Bytes = ToBigEndian4(CkmSha256);
	private static readonly byte[] CkcX509Bytes = [0, 0, 0, 0];
	private static readonly byte[] TrueByte = [1];
	private static readonly byte[] FalseByte = [0];
	private static readonly byte[] DefaultTrustLabel = [0xA5, 0x00, 0x5A];

	public static NssReadState ReadDistrustedCerts(string profileDir) {
		var cert9Path = Path.Combine(profileDir, "cert9.db");
		var key4Path = Path.Combine(profileDir, "key4.db");
		var empty = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

		if (!File.Exists(cert9Path) || !File.Exists(key4Path)) {
			return new NssReadState(NssKeyStatus.MissingOrCorrupt, empty, "NSS cert9.db or key4.db not found.");
		}

		var keyMaterial = NssKey4Reader.TryReadEmptyPasswordKey(key4Path);
		if (keyMaterial.Status != NssKeyStatus.Unlocked || keyMaterial.GlobalSalt is null) {
			return new NssReadState(keyMaterial.Status, empty, keyMaterial.Details);
		}

		try {
			var sigs = LoadKey4Signatures(key4Path);
			var certSha256ByIssuerSerial = new Dictionary<string, string>(StringComparer.Ordinal);
			var certSha256BySha1Hex = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
			var distrusted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

			var connStr = new SqliteConnectionStringBuilder {
				DataSource = cert9Path,
				Mode = SqliteOpenMode.ReadOnly,
				Pooling = false
			}.ToString();

			using var conn = new SqliteConnection(connStr);
			conn.Open();

			using (var certCmd = conn.CreateCommand()) {
				certCmd.CommandText = "SELECT a11, a81, a82 FROM nssPublic WHERE a0 = $ckoCert AND a11 IS NOT NULL;";
				certCmd.Parameters.AddWithValue("$ckoCert", CkoCertBytes);
				using var reader = certCmd.ExecuteReader();
				while (reader.Read()) {
					var der = ReadBlobOrNull(reader, 0);
					if (der is null) {
						continue;
					}

					var sha256 = X509CertificateHelper.ComputeSha256Hex(der);
					var sha1Hex = Convert.ToHexStringLower(ComputeHash(HashAlgorithmName.SHA1, der));
					certSha256BySha1Hex[sha1Hex] = sha256;
					certSha256BySha1Hex[sha256] = sha256;

					var issuer = ReadBlobOrNull(reader, 1);
					var serial = ReadBlobOrNull(reader, 2);
					if (issuer is not null && serial is not null) {
						certSha256ByIssuerSerial[MakeIssuerSerialKey(issuer, serial)] = sha256;
					}
				}
			}

			var hasPkcs11Trust = HasPkcs11TrustColumns(conn, tx: null);

			ReadDistrustedTrustRows(
				conn,
				CkoTrustBytes,
				"ace536358",
				"ace5363b4",
				CktNotTrustedBytes,
				CkaTrustServerAuth,
				CkaCertSha1Hash,
				keyMaterial.GlobalSalt,
				sigs,
				certSha256BySha1Hex,
				certSha256ByIssuerSerial,
				distrusted);

			if (hasPkcs11Trust) {
				ReadDistrustedTrustRows(
					conn,
					CkoPkcsTrustBytes,
					"a62c",
					"a635",
					CktPkcsNotTrustedBytes,
					CkaPkcsTrustServerAuth,
					CkaHashOfCertificate,
					keyMaterial.GlobalSalt,
					sigs,
					certSha256BySha1Hex,
					certSha256ByIssuerSerial,
					distrusted);
			}

			return new NssReadState(NssKeyStatus.Unlocked, distrusted);
		}
		catch (SqliteException ex) {
			return new NssReadState(NssKeyStatus.MissingOrCorrupt, empty, $"SQLite error reading cert9.db: {ex.Message}");
		}
		catch (IOException ex) {
			return new NssReadState(NssKeyStatus.MissingOrCorrupt, empty, $"I/O error reading cert9.db: {ex.Message}");
		}
	}

	public NssApplyOutcome ApplyDistrust(
		string profileDir,
		IReadOnlyList<LoadedCertEntry> toAdd,
		IReadOnlyList<string> toRemoveSha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		string adapterId,
		bool isUserScope,
		IReadOnlyList<ArchivedCert>? existingArchived = null) {
		if (toAdd.Count == 0 && toRemoveSha256.Count == 0) {
			return new NssApplyOutcome([], []);
		}

		if (lockChecker.IsProfileLocked(profileDir)) {
			throw new AdapterOperationException(
				$"NSS profile '{profileDir}' is locked by a running browser process. Close the browser and run 'revokecncerts sync'.");
		}

		var cert9Path = Path.Combine(profileDir, "cert9.db");
		var key4Path = Path.Combine(profileDir, "key4.db");
		if (!File.Exists(cert9Path) || !File.Exists(key4Path)) {
			throw new AdapterOperationException($"NSS database files not found in '{profileDir}'.");
		}

		var keyMaterial = NssKey4Reader.TryReadEmptyPasswordKey(key4Path);
		if (keyMaterial.Status == NssKeyStatus.PrimaryPasswordLocked) {
			throw new AdapterOperationException($"PrimaryPasswordLocked: NSS profile '{profileDir}' is protected by a Primary Password.");
		}

		if (keyMaterial.Status != NssKeyStatus.Unlocked || keyMaterial.GlobalSalt is null) {
			throw new AdapterOperationException($"Cannot open NSS key4.db in '{profileDir}': {keyMaterial.Details}");
		}

		_ = baselineBackup.CaptureFirstTouchIfAbsent(baselineDir, adapterId, cert9Path, isUserScope);
		_ = baselineBackup.CaptureFirstTouchIfAbsent(baselineDir, adapterId, key4Path, isUserScope);

		var archivedBySha = new Dictionary<string, ArchivedCert>(StringComparer.OrdinalIgnoreCase);
		if (existingArchived is not null) {
			foreach (var item in existingArchived) {
				archivedBySha[item.Sha256] = item;
			}
		}

		var added = new List<string>(toAdd.Count);
		var newlyArchived = new List<ArchivedCert>();
		var writtenSigIds = new List<string>();
		var certConnStr = new SqliteConnectionStringBuilder { DataSource = cert9Path, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString();
		var keyConnStr = new SqliteConnectionStringBuilder { DataSource = key4Path, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString();

		try {
			using (var certConn = new SqliteConnection(certConnStr))
			using (var keyConn = new SqliteConnection(keyConnStr)) {
				certConn.Open();
				keyConn.Open();
				SetDeleteJournalMode(certConn);
				SetDeleteJournalMode(keyConn);

				using var certTx = certConn.BeginTransaction();
				using var keyTx = keyConn.BeginTransaction();

				var hasPkcs11Trust = HasPkcs11TrustColumns(certConn, certTx);
				var usedIds = LoadUsedObjectIds(certConn, certTx);
				var nextId = ComputeInitialObjectId(usedIds);

				foreach (var entry in toAdd) {
					var archived = UpsertDistrustEntry(
						certConn,
						certTx,
						keyConn,
						keyTx,
						keyMaterial.GlobalSalt,
						entry,
						hasPkcs11Trust,
						usedIds,
						ref nextId,
						writtenSigIds);
					if (archived is not null) {
						newlyArchived.Add(archived);
					}

					added.Add(entry.Metadata.Sha256);
				}

				foreach (var sha in toRemoveSha256) {
					archivedBySha.TryGetValue(sha, out var priorArchive);
					RemoveDistrustEntry(certConn, certTx, keyConn, keyTx, keyMaterial.GlobalSalt, sha, hasPkcs11Trust, priorArchive, writtenSigIds);
				}

				keyTx.Commit();
				try {
					certTx.Commit();
				}
				catch (SqliteException) {
					CompensateKeySignatures(keyConn, writtenSigIds);
					throw;
				}
			}

			baselineBackup.RecordPostApplyFileHash(baselineDir, cert9Path, isUserScope);
			baselineBackup.RecordPostApplyFileHash(baselineDir, key4Path, isUserScope);
			return new NssApplyOutcome(added, newlyArchived);
		}
		catch (SqliteException ex) {
			throw new AdapterOperationException($"SQLite error updating NSS profile '{profileDir}': {ex.Message}");
		}
		finally {
			if (isUserScope) {
				ownershipRestorer.RestoreUserOwnershipIfSudo(cert9Path);
				ownershipRestorer.RestoreUserOwnershipIfSudo(key4Path);
			}
		}
	}

	public void Restore(
		string profileDir,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force,
		bool isUserScope) {
		var cert9Path = Path.Combine(profileDir, "cert9.db");
		var key4Path = Path.Combine(profileDir, "key4.db");

		if (rawBaseline) {
			if (lockChecker.IsProfileLocked(profileDir)) {
				throw new AdapterOperationException(
					$"NSS profile '{profileDir}' is locked by a running browser process. Close the browser and retry restore.");
			}

			var manifest = BaselineBackupManager.LoadManifest(baselineDir);
			var fullCert9 = Path.GetFullPath(cert9Path);
			var fullKey4 = Path.GetFullPath(key4Path);
			if (manifest.Files.TryGetValue(fullCert9, out var certRec)) {
				RemoveSqliteSidecars(cert9Path);
				baselineBackup.RestoreRawBaselineFile(certRec, baselineDir, force, isUserScope);
			}

			if (manifest.Files.TryGetValue(fullKey4, out var keyRec)) {
				RemoveSqliteSidecars(key4Path);
				baselineBackup.RestoreRawBaselineFile(keyRec, baselineDir, force, isUserScope);
			}

			return;
		}

		if (owned.OwnedSha256.Count == 0 || !File.Exists(cert9Path) || !File.Exists(key4Path)) {
			return;
		}

		_ = ApplyDistrust(profileDir, [], owned.OwnedSha256, baselineBackup, baselineDir, owned.AdapterId, isUserScope, owned.ArchivedCerts);
	}

	private static ArchivedCert? UpsertDistrustEntry(
		SqliteConnection certConn,
		SqliteTransaction certTx,
		SqliteConnection keyConn,
		SqliteTransaction keyTx,
		byte[] globalSalt,
		LoadedCertEntry entry,
		bool hasPkcs11Trust,
		HashSet<uint> usedIds,
		ref uint nextId,
		List<string> writtenSigIds) {
		var rawDer = entry.Certificate.RawDer;
		using var x509 = X509CertificateLoader.LoadCertificate(rawDer);
		var issuerDer = x509.IssuerName.RawData;
		var subjectDer = x509.SubjectName.RawData;
		var serialAsn1 = ExtractRawAsn1Serial(rawDer, x509.SerialNumberBytes.Span);
		var ckaId = ComputeHash(HashAlgorithmName.SHA1, x509.GetPublicKey());
		var sha1Hash = ComputeHash(HashAlgorithmName.SHA1, rawDer);
		var sha256Hash = ComputeHash(HashAlgorithmName.SHA256, rawDer);
		var md5Hash = ComputeHash(HashAlgorithmName.MD5, rawDer);
		var labelBytes = Encoding.UTF8.GetBytes(entry.Metadata.Name);

		ArchivedCert? archived = null;
		var existingCertId = FindObjectRowId(certConn, certTx, CkoCertBytes, issuerDer, serialAsn1);
		if (existingCertId is null) {
			var certId = AllocateObjectId(usedIds, ref nextId);
			using var insCert = certConn.CreateCommand();
			insCert.Transaction = certTx;
			insCert.CommandText = """
				INSERT INTO nssPublic (id, a0, a1, a2, a3, a11, a80, a81, a82, a101, a102, a170)
				VALUES ($id, $a0, $a1, $a2, $a3, $a11, $a80, $a81, $a82, $a101, $a102, $a170);
				""";
			insCert.Parameters.AddWithValue("$id", (long)certId);
			insCert.Parameters.AddWithValue("$a0", CkoCertBytes);
			insCert.Parameters.AddWithValue("$a1", TrueByte);
			insCert.Parameters.AddWithValue("$a2", FalseByte);
			insCert.Parameters.AddWithValue("$a3", labelBytes);
			insCert.Parameters.AddWithValue("$a11", rawDer);
			insCert.Parameters.AddWithValue("$a80", CkcX509Bytes);
			insCert.Parameters.AddWithValue("$a81", issuerDer);
			insCert.Parameters.AddWithValue("$a82", serialAsn1);
			insCert.Parameters.AddWithValue("$a101", subjectDer);
			insCert.Parameters.AddWithValue("$a102", ckaId);
			insCert.Parameters.AddWithValue("$a170", TrueByte);
			insCert.ExecuteNonQuery();
		}
		else {
			archived = new ArchivedCert(AliasPreExistingCert, entry.Metadata.Sha256, string.Empty);
		}

		// Modern NSS 3.98+ (PKCS#11 v3.2) looks up CKO_TRUST (0x0B) first, falling back to legacy CKO_NSS_TRUST (0xCE534353).
		var existingPkcsTrustRowId = hasPkcs11Trust
			? FindPkcs11TrustObjectRowId(certConn, certTx, issuerDer, serialAsn1, sha1Hash, sha256Hash)
			: null;
		if (existingPkcsTrustRowId is not null) {
			var pkcsRowId = existingPkcsTrustRowId.Value;
			var pkcsObjId = unchecked((uint)pkcsRowId);
			var priorPkcsSnapshot = SnapshotPkcs11TrustRow(certConn, certTx, pkcsRowId);
			if (priorPkcsSnapshot is not null) {
				archived = new ArchivedCert(AliasPreExistingPkcs11Trust, entry.Metadata.Sha256, Convert.ToBase64String(priorPkcsSnapshot));
			}

			using var updPkcs = certConn.CreateCommand();
			updPkcs.Transaction = certTx;
			updPkcs.CommandText = """
				UPDATE nssPublic
				SET a62c = $t, a62d = $t, a62e = $t, a62f = $t, a635 = $hash, a8c = $alg
				WHERE id = $id;
				""";
			updPkcs.Parameters.AddWithValue("$t", CktPkcsNotTrustedBytes);
			updPkcs.Parameters.AddWithValue("$hash", sha256Hash);
			updPkcs.Parameters.AddWithValue("$alg", CkmSha256Bytes);
			updPkcs.Parameters.AddWithValue("$id", pkcsRowId);
			updPkcs.ExecuteNonQuery();

			WritePkcs11TrustSignatures(
				keyConn,
				keyTx,
				globalSalt,
				pkcsObjId,
				CktPkcsNotTrustedBytes,
				CktPkcsNotTrustedBytes,
				CktPkcsNotTrustedBytes,
				CktPkcsNotTrustedBytes,
				sha256Hash,
				CkmSha256Bytes,
				writtenSigIds);

			return archived;
		}

		var existingTrustRowId = FindTrustObjectRowId(certConn, certTx, issuerDer, serialAsn1, sha1Hash);
		if (existingTrustRowId is not null) {
			var trustRowId = existingTrustRowId.Value;
			var trustObjId = unchecked((uint)trustRowId);
			var priorTrustSnapshot = SnapshotTrustRow(certConn, certTx, trustRowId);
			if (priorTrustSnapshot is not null) {
				archived = new ArchivedCert(AliasPreExistingTrust, entry.Metadata.Sha256, Convert.ToBase64String(priorTrustSnapshot));
			}

			using var updTrust = certConn.CreateCommand();
			updTrust.Transaction = certTx;
			updTrust.CommandText = """
				UPDATE nssPublic
				SET ace536358 = $t, ace536359 = $t, ace53635a = $t, ace53635b = $t,
				    ace536360 = $stepUp, ace5363b4 = $sha1, ace5363b5 = $md5
				WHERE id = $id;
				""";
			updTrust.Parameters.AddWithValue("$t", CktNotTrustedBytes);
			updTrust.Parameters.AddWithValue("$stepUp", FalseByte);
			updTrust.Parameters.AddWithValue("$sha1", sha1Hash);
			updTrust.Parameters.AddWithValue("$md5", md5Hash);
			updTrust.Parameters.AddWithValue("$id", trustRowId);
			updTrust.ExecuteNonQuery();

			WriteTrustSignatures(
				keyConn,
				keyTx,
				globalSalt,
				trustObjId,
				CktNotTrustedBytes,
				CktNotTrustedBytes,
				CktNotTrustedBytes,
				CktNotTrustedBytes,
				FalseByte,
				sha1Hash,
				md5Hash,
				writtenSigIds);

			return archived;
		}

		if (hasPkcs11Trust) {
			var newPkcsObjId = AllocateObjectId(usedIds, ref nextId);
			using var insPkcs = certConn.CreateCommand();
			insPkcs.Transaction = certTx;
			insPkcs.CommandText = """
				INSERT INTO nssPublic (id, a0, a1, a2, a3, a81, a82, a170, a62c, a62d, a62e, a62f, a635, a8c)
				VALUES ($id, $a0, $a1, $a2, $a3, $a81, $a82, $a170, $t, $t, $t, $t, $hash, $alg);
				""";
			insPkcs.Parameters.AddWithValue("$id", (long)newPkcsObjId);
			insPkcs.Parameters.AddWithValue("$a0", CkoPkcsTrustBytes);
			insPkcs.Parameters.AddWithValue("$a1", TrueByte);
			insPkcs.Parameters.AddWithValue("$a2", FalseByte);
			insPkcs.Parameters.AddWithValue("$a3", DefaultTrustLabel);
			insPkcs.Parameters.AddWithValue("$a81", issuerDer);
			insPkcs.Parameters.AddWithValue("$a82", serialAsn1);
			insPkcs.Parameters.AddWithValue("$a170", TrueByte);
			insPkcs.Parameters.AddWithValue("$t", CktPkcsNotTrustedBytes);
			insPkcs.Parameters.AddWithValue("$hash", sha256Hash);
			insPkcs.Parameters.AddWithValue("$alg", CkmSha256Bytes);
			insPkcs.ExecuteNonQuery();

			WritePkcs11TrustSignatures(
				keyConn,
				keyTx,
				globalSalt,
				newPkcsObjId,
				CktPkcsNotTrustedBytes,
				CktPkcsNotTrustedBytes,
				CktPkcsNotTrustedBytes,
				CktPkcsNotTrustedBytes,
				sha256Hash,
				CkmSha256Bytes,
				writtenSigIds);

			return archived;
		}

		var newTrustObjId = AllocateObjectId(usedIds, ref nextId);
		using (var insTrust = certConn.CreateCommand()) {
			insTrust.Transaction = certTx;
			insTrust.CommandText = """
				INSERT INTO nssPublic (id, a0, a1, a2, a3, a81, a82, a170, ace536358, ace536359, ace53635a, ace53635b, ace536360, ace5363b4, ace5363b5)
				VALUES ($id, $a0, $a1, $a2, $a3, $a81, $a82, $a170, $t, $t, $t, $t, $stepUp, $sha1, $md5);
				""";
			insTrust.Parameters.AddWithValue("$id", (long)newTrustObjId);
			insTrust.Parameters.AddWithValue("$a0", CkoTrustBytes);
			insTrust.Parameters.AddWithValue("$a1", TrueByte);
			insTrust.Parameters.AddWithValue("$a2", FalseByte);
			insTrust.Parameters.AddWithValue("$a3", DefaultTrustLabel);
			insTrust.Parameters.AddWithValue("$a81", issuerDer);
			insTrust.Parameters.AddWithValue("$a82", serialAsn1);
			insTrust.Parameters.AddWithValue("$a170", TrueByte);
			insTrust.Parameters.AddWithValue("$t", CktNotTrustedBytes);
			insTrust.Parameters.AddWithValue("$stepUp", FalseByte);
			insTrust.Parameters.AddWithValue("$sha1", sha1Hash);
			insTrust.Parameters.AddWithValue("$md5", md5Hash);
			insTrust.ExecuteNonQuery();
		}

		WriteTrustSignatures(
			keyConn,
			keyTx,
			globalSalt,
			newTrustObjId,
			CktNotTrustedBytes,
			CktNotTrustedBytes,
			CktNotTrustedBytes,
			CktNotTrustedBytes,
			FalseByte,
			sha1Hash,
			md5Hash,
			writtenSigIds);

		return archived;
	}

	private static void RemoveDistrustEntry(
		SqliteConnection certConn,
		SqliteTransaction certTx,
		SqliteConnection keyConn,
		SqliteTransaction keyTx,
		byte[] globalSalt,
		string targetSha256,
		bool hasPkcs11Trust,
		ArchivedCert? priorArchive,
		List<string> writtenSigIds) {
		var certIdsToDelete = new List<long>();
		var matchedCerts = new List<(byte[] Issuer, byte[] Serial, byte[] Sha1, byte[] Sha256, byte[] Md5)>();

		using (var cmd = certConn.CreateCommand()) {
			cmd.Transaction = certTx;
			cmd.CommandText = "SELECT id, a11, a81, a82 FROM nssPublic WHERE a0 = $ckoCert AND a11 IS NOT NULL;";
			cmd.Parameters.AddWithValue("$ckoCert", CkoCertBytes);
			using var reader = cmd.ExecuteReader();
			while (reader.Read()) {
				var der = ReadBlobOrNull(reader, 1);
				if (der is null) {
					continue;
				}

				if (string.Equals(X509CertificateHelper.ComputeSha256Hex(der), targetSha256, StringComparison.OrdinalIgnoreCase)) {
					certIdsToDelete.Add(reader.GetInt64(0));
					var issuer = ReadBlobOrNull(reader, 2);
					var serial = ReadBlobOrNull(reader, 3);
					if (issuer is not null && serial is not null) {
						matchedCerts.Add((
							issuer,
							serial,
							ComputeHash(HashAlgorithmName.SHA1, der),
							ComputeHash(HashAlgorithmName.SHA256, der),
							ComputeHash(HashAlgorithmName.MD5, der)));
					}
				}
			}
		}

		var preserveCert = priorArchive is not null
			&& (string.Equals(priorArchive.Alias, AliasPreExistingCert, StringComparison.Ordinal)
				|| string.Equals(priorArchive.Alias, AliasPreExistingTrust, StringComparison.Ordinal)
				|| string.Equals(priorArchive.Alias, AliasPreExistingPkcs11Trust, StringComparison.Ordinal));
		(byte[] ServerAuth, byte[] Email, byte[] CodeSigning, byte[] ClientAuth, byte[] StepUp) origTrust = ([], [], [], [], []);
		var restorePriorTrust = priorArchive is not null
			&& string.Equals(priorArchive.Alias, AliasPreExistingTrust, StringComparison.Ordinal)
			&& TryDecodeTrustSnapshot(priorArchive.Base64Der, out origTrust);
		(byte[] ServerAuth, byte[] ClientAuth, byte[] CodeSigning, byte[] Email, byte[] HashAlg) origPkcsTrust = ([], [], [], [], []);
		var restorePriorPkcsTrust = priorArchive is not null
			&& string.Equals(priorArchive.Alias, AliasPreExistingPkcs11Trust, StringComparison.Ordinal)
			&& TryDecodePkcs11TrustSnapshot(priorArchive.Base64Der, out origPkcsTrust);

		foreach (var (issuer, serial, sha1, sha256, md5) in matchedCerts) {
			if (hasPkcs11Trust) {
				var pkcsRowIds = new List<long>();
				using (var findPkcs = certConn.CreateCommand()) {
					findPkcs.Transaction = certTx;
					findPkcs.CommandText = "SELECT id FROM nssPublic WHERE a0 = $ckoPkcs AND ((a81 = $issuer AND a82 = $serial) OR a635 = $sha1 OR a635 = $sha256);";
					findPkcs.Parameters.AddWithValue("$ckoPkcs", CkoPkcsTrustBytes);
					findPkcs.Parameters.AddWithValue("$issuer", issuer);
					findPkcs.Parameters.AddWithValue("$serial", serial);
					findPkcs.Parameters.AddWithValue("$sha1", sha1);
					findPkcs.Parameters.AddWithValue("$sha256", sha256);
					using var reader = findPkcs.ExecuteReader();
					while (reader.Read()) {
						pkcsRowIds.Add(reader.GetInt64(0));
					}
				}

				foreach (var pkcsRowId in pkcsRowIds) {
					var pkcsObjId = unchecked((uint)pkcsRowId);
					if (restorePriorPkcsTrust) {
						var restoredAlg = origPkcsTrust.HashAlg.AsSpan().SequenceEqual(CkmSha1Bytes) ? CkmSha1Bytes : CkmSha256Bytes;
						var restoredHash = restoredAlg == CkmSha1Bytes ? sha1 : sha256;
						using var updPkcs = certConn.CreateCommand();
						updPkcs.Transaction = certTx;
						updPkcs.CommandText = """
							UPDATE nssPublic
							SET a62c = $s, a62d = $c, a62e = $cs, a62f = $e, a635 = $hash, a8c = $alg
							WHERE id = $id;
							""";
						updPkcs.Parameters.AddWithValue("$s", origPkcsTrust.ServerAuth);
						updPkcs.Parameters.AddWithValue("$c", origPkcsTrust.ClientAuth);
						updPkcs.Parameters.AddWithValue("$cs", origPkcsTrust.CodeSigning);
						updPkcs.Parameters.AddWithValue("$e", origPkcsTrust.Email);
						updPkcs.Parameters.AddWithValue("$hash", restoredHash);
						updPkcs.Parameters.AddWithValue("$alg", restoredAlg);
						updPkcs.Parameters.AddWithValue("$id", pkcsRowId);
						updPkcs.ExecuteNonQuery();

						WritePkcs11TrustSignatures(
							keyConn,
							keyTx,
							globalSalt,
							pkcsObjId,
							origPkcsTrust.ServerAuth,
							origPkcsTrust.ClientAuth,
							origPkcsTrust.CodeSigning,
							origPkcsTrust.Email,
							restoredHash,
							restoredAlg,
							writtenSigIds);
						continue;
					}

					DeleteTrustObjectAndSignatures(certConn, certTx, keyConn, keyTx, pkcsRowId, pkcsObjId);
				}
			}

			var trustRowIds = new List<long>();
			using (var findTrust = certConn.CreateCommand()) {
				findTrust.Transaction = certTx;
				findTrust.CommandText = "SELECT id FROM nssPublic WHERE a0 = $ckoTrust AND ((a81 = $issuer AND a82 = $serial) OR ace5363b4 = $sha1);";
				findTrust.Parameters.AddWithValue("$ckoTrust", CkoTrustBytes);
				findTrust.Parameters.AddWithValue("$issuer", issuer);
				findTrust.Parameters.AddWithValue("$serial", serial);
				findTrust.Parameters.AddWithValue("$sha1", sha1);
				using var reader = findTrust.ExecuteReader();
				while (reader.Read()) {
					trustRowIds.Add(reader.GetInt64(0));
				}
			}

			foreach (var trustRowId in trustRowIds) {
				var trustObjId = unchecked((uint)trustRowId);
				if (restorePriorTrust) {
					using var updTrust = certConn.CreateCommand();
					updTrust.Transaction = certTx;
					updTrust.CommandText = """
						UPDATE nssPublic
						SET ace536358 = $s8, ace536359 = $s9, ace53635a = $sa, ace53635b = $sb,
						    ace536360 = $stepUp, ace5363b4 = $sha1, ace5363b5 = $md5
						WHERE id = $id;
						""";
					updTrust.Parameters.AddWithValue("$s8", origTrust.ServerAuth);
					updTrust.Parameters.AddWithValue("$s9", origTrust.Email);
					updTrust.Parameters.AddWithValue("$sa", origTrust.CodeSigning);
					updTrust.Parameters.AddWithValue("$sb", origTrust.ClientAuth);
					updTrust.Parameters.AddWithValue("$stepUp", origTrust.StepUp);
					updTrust.Parameters.AddWithValue("$sha1", sha1);
					updTrust.Parameters.AddWithValue("$md5", md5);
					updTrust.Parameters.AddWithValue("$id", trustRowId);
					updTrust.ExecuteNonQuery();

					WriteTrustSignatures(
						keyConn,
						keyTx,
						globalSalt,
						trustObjId,
						origTrust.ServerAuth,
						origTrust.Email,
						origTrust.CodeSigning,
						origTrust.ClientAuth,
						origTrust.StepUp,
						sha1,
						md5,
						writtenSigIds);
					continue;
				}

				DeleteTrustObjectAndSignatures(certConn, certTx, keyConn, keyTx, trustRowId, trustObjId);
			}
		}

		if (preserveCert) {
			return;
		}

		foreach (var certId in certIdsToDelete) {
			using var delCert = certConn.CreateCommand();
			delCert.Transaction = certTx;
			delCert.CommandText = "DELETE FROM nssPublic WHERE id = $id;";
			delCert.Parameters.AddWithValue("$id", certId);
			delCert.ExecuteNonQuery();
		}
	}

	private static void DeleteTrustObjectAndSignatures(
		SqliteConnection certConn,
		SqliteTransaction certTx,
		SqliteConnection keyConn,
		SqliteTransaction keyTx,
		long trustRowId,
		uint trustObjId) {
		using (var delTrust = certConn.CreateCommand()) {
			delTrust.Transaction = certTx;
			delTrust.CommandText = "DELETE FROM nssPublic WHERE id = $id;";
			delTrust.Parameters.AddWithValue("$id", trustRowId);
			delTrust.ExecuteNonQuery();
		}

		using (var delSigs = keyConn.CreateCommand()) {
			delSigs.Transaction = keyTx;
			delSigs.CommandText = "DELETE FROM metaData WHERE id LIKE $prefix;";
			delSigs.Parameters.AddWithValue("$prefix", $"sig_cert_{trustObjId:x8}_%");
			delSigs.ExecuteNonQuery();
		}
	}

	private static void WritePkcs11TrustSignatures(
		SqliteConnection keyConn,
		SqliteTransaction keyTx,
		byte[] globalSalt,
		uint trustId,
		byte[] serverAuth,
		byte[] clientAuth,
		byte[] codeSigning,
		byte[] email,
		byte[] sha1Hash,
		byte[] nameHashAlg,
		List<string> writtenSigIds) {
		(uint AttrType, byte[] AttrVal)[] signedAttrs = [
			(CkaPkcsTrustServerAuth, serverAuth),
			(CkaPkcsTrustClientAuth, clientAuth),
			(CkaPkcsTrustCodeSigning, codeSigning),
			(CkaPkcsTrustEmailProtection, email),
			(CkaHashOfCertificate, sha1Hash),
			(CkaNameHashAlgorithm, nameHashAlg)
		];

		WriteAttributeSignatures(keyConn, keyTx, globalSalt, trustId, signedAttrs, writtenSigIds);
	}

	private static void WriteTrustSignatures(
		SqliteConnection keyConn,
		SqliteTransaction keyTx,
		byte[] globalSalt,
		uint trustId,
		byte[] serverAuth,
		byte[] email,
		byte[] codeSigning,
		byte[] clientAuth,
		byte[] stepUp,
		byte[] sha1Hash,
		byte[] md5Hash,
		List<string> writtenSigIds) {
		(uint AttrType, byte[] AttrVal)[] signedAttrs = [
			(CkaTrustServerAuth, serverAuth),
			(CkaTrustEmailProtection, email),
			(CkaTrustCodeSigning, codeSigning),
			(CkaTrustClientAuth, clientAuth),
			(CkaTrustStepUpApproved, stepUp),
			(CkaCertSha1Hash, sha1Hash),
			(CkaCertMd5Hash, md5Hash)
		];

		WriteAttributeSignatures(keyConn, keyTx, globalSalt, trustId, signedAttrs, writtenSigIds);
	}

	private static void WriteAttributeSignatures(
		SqliteConnection keyConn,
		SqliteTransaction keyTx,
		byte[] globalSalt,
		uint trustId,
		ReadOnlySpan<(uint AttrType, byte[] AttrVal)> signedAttrs,
		List<string> writtenSigIds) {
		foreach (var (attrType, attrVal) in signedAttrs) {
			var sigId = FormatSigId(trustId, attrType);
			var sigDer = NssKey4Reader.BuildPbmac1Signature(globalSalt, trustId, attrType, attrVal);
			using var upsertSig = keyConn.CreateCommand();
			upsertSig.Transaction = keyTx;
			upsertSig.CommandText = "INSERT OR REPLACE INTO metaData (id, item1, item2) VALUES ($id, $item1, $item2);";
			upsertSig.Parameters.AddWithValue("$id", sigId);
			upsertSig.Parameters.AddWithValue("$item1", sigDer);
			upsertSig.Parameters.AddWithValue("$item2", Array.Empty<byte>());
			upsertSig.ExecuteNonQuery();
			writtenSigIds.Add(sigId);
		}
	}

	private static void ReadDistrustedTrustRows(
		SqliteConnection conn,
		byte[] ckoClassBytes,
		string serverAuthCol,
		string sha1Col,
		byte[] notTrustedBytes,
		uint serverAuthAttr,
		uint sha1Attr,
		byte[] globalSalt,
		Dictionary<string, byte[]> sigs,
		Dictionary<string, string> certSha256BySha1Hex,
		Dictionary<string, string> certSha256ByIssuerSerial,
		HashSet<string> distrusted) {
		using var trustCmd = conn.CreateCommand();
		trustCmd.CommandText = $"SELECT id, a81, a82, {serverAuthCol}, {sha1Col} FROM nssPublic WHERE a0 = $ckoTrust;";
		trustCmd.Parameters.AddWithValue("$ckoTrust", ckoClassBytes);
		using var reader = trustCmd.ExecuteReader();
		while (reader.Read()) {
			var objId = unchecked((uint)reader.GetInt64(0));
			var serverAuth = ReadBlobOrNull(reader, 3);
			if (serverAuth is null || !serverAuth.AsSpan().SequenceEqual(notTrustedBytes)) {
				continue;
			}

			var sigKey = FormatSigId(objId, serverAuthAttr);
			if (!sigs.TryGetValue(sigKey, out var sigDer)
				|| !NssKey4Reader.VerifyPbmac1Signature(globalSalt, sigDer, objId, serverAuthAttr, serverAuth)) {
				continue;
			}

			string? matchedSha256 = null;
			var sha1Bytes = ReadBlobOrNull(reader, 4);
			if (sha1Bytes is not null) {
				var sha1SigKey = FormatSigId(objId, sha1Attr);
				if (sigs.TryGetValue(sha1SigKey, out var sha1SigDer)
					&& NssKey4Reader.VerifyPbmac1Signature(globalSalt, sha1SigDer, objId, sha1Attr, sha1Bytes)) {
					certSha256BySha1Hex.TryGetValue(Convert.ToHexStringLower(sha1Bytes), out matchedSha256);
				}
			}

			if (matchedSha256 is null) {
				var issuer = ReadBlobOrNull(reader, 1);
				var serial = ReadBlobOrNull(reader, 2);
				if (issuer is not null && serial is not null) {
					certSha256ByIssuerSerial.TryGetValue(MakeIssuerSerialKey(issuer, serial), out matchedSha256);
				}
			}

			if (matchedSha256 is not null) {
				distrusted.Add(matchedSha256);
			}
		}
	}

	private static bool HasPkcs11TrustColumns(SqliteConnection conn, SqliteTransaction? tx) {
		using var cmd = conn.CreateCommand();
		cmd.Transaction = tx;
		cmd.CommandText = "PRAGMA table_info(nssPublic);";
		using var reader = cmd.ExecuteReader();
		while (reader.Read()) {
			if (!reader.IsDBNull(1) && string.Equals(reader.GetString(1), "a62c", StringComparison.OrdinalIgnoreCase)) {
				return true;
			}
		}

		return false;
	}

	private static void CompensateKeySignatures(SqliteConnection keyConn, List<string> writtenSigIds) {
		if (writtenSigIds.Count == 0) {
			return;
		}

		try {
			using var tx = keyConn.BeginTransaction();
			foreach (var sigId in writtenSigIds) {
				using var cmd = keyConn.CreateCommand();
				cmd.Transaction = tx;
				cmd.CommandText = "DELETE FROM metaData WHERE id = $id;";
				cmd.Parameters.AddWithValue("$id", sigId);
				cmd.ExecuteNonQuery();
			}

			tx.Commit();
		}
		catch (SqliteException) {
			// Best-effort compensation only; original commit exception is rethrown.
		}
	}

	private static byte[]? SnapshotTrustRow(SqliteConnection certConn, SqliteTransaction certTx, long trustRowId) {
		using var cmd = certConn.CreateCommand();
		cmd.Transaction = certTx;
		cmd.CommandText = "SELECT ace536358, ace536359, ace53635a, ace53635b, ace536360 FROM nssPublic WHERE id = $id LIMIT 1;";
		cmd.Parameters.AddWithValue("$id", trustRowId);
		using var reader = cmd.ExecuteReader();
		if (!reader.Read()) {
			return null;
		}

		var s8 = ReadBlobOrNull(reader, 0) is { Length: 4 } b8 ? b8 : CktNssUnknownBytes;
		var s9 = ReadBlobOrNull(reader, 1) is { Length: 4 } b9 ? b9 : CktNssUnknownBytes;
		var sa = ReadBlobOrNull(reader, 2) is { Length: 4 } ba ? ba : CktNssUnknownBytes;
		var sb = ReadBlobOrNull(reader, 3) is { Length: 4 } bb ? bb : CktNssUnknownBytes;
		var step = ReadBlobOrNull(reader, 4) is { Length: 1 } bStep ? bStep : FalseByte;

		var buf = new byte[17];
		s8.CopyTo(buf, 0);
		s9.CopyTo(buf, 4);
		sa.CopyTo(buf, 8);
		sb.CopyTo(buf, 12);
		buf[16] = step[0];
		return buf;
	}

	private static byte[]? SnapshotPkcs11TrustRow(SqliteConnection certConn, SqliteTransaction certTx, long trustRowId) {
		using var cmd = certConn.CreateCommand();
		cmd.Transaction = certTx;
		cmd.CommandText = "SELECT a62c, a62d, a62e, a62f, a8c FROM nssPublic WHERE id = $id LIMIT 1;";
		cmd.Parameters.AddWithValue("$id", trustRowId);
		using var reader = cmd.ExecuteReader();
		if (!reader.Read()) {
			return null;
		}

		var s = ReadBlobOrNull(reader, 0) is { Length: 4 } bs ? bs : CktPkcsTrustUnknownBytes;
		var c = ReadBlobOrNull(reader, 1) is { Length: 4 } bc ? bc : CktPkcsTrustUnknownBytes;
		var cs = ReadBlobOrNull(reader, 2) is { Length: 4 } bcs ? bcs : CktPkcsTrustUnknownBytes;
		var e = ReadBlobOrNull(reader, 3) is { Length: 4 } be ? be : CktPkcsTrustUnknownBytes;
		var alg = ReadBlobOrNull(reader, 4) is { Length: 4 } balg ? balg : CkmSha1Bytes;

		var buf = new byte[20];
		s.CopyTo(buf, 0);
		c.CopyTo(buf, 4);
		cs.CopyTo(buf, 8);
		e.CopyTo(buf, 12);
		alg.CopyTo(buf, 16);
		return buf;
	}

	private static bool TryDecodePkcs11TrustSnapshot(
		string base64,
		out (byte[] ServerAuth, byte[] ClientAuth, byte[] CodeSigning, byte[] Email, byte[] HashAlg) trust) {
		trust = ([], [], [], [], []);
		if (string.IsNullOrWhiteSpace(base64)) {
			return false;
		}

		try {
			var raw = Convert.FromBase64String(base64);
			if (raw.Length != 20) {
				return false;
			}

			trust = (raw[0..4], raw[4..8], raw[8..12], raw[12..16], raw[16..20]);
			return true;
		}
		catch (FormatException) {
			return false;
		}
	}

	private static bool TryDecodeTrustSnapshot(
		string base64,
		out (byte[] ServerAuth, byte[] Email, byte[] CodeSigning, byte[] ClientAuth, byte[] StepUp) trust) {
		trust = ([], [], [], [], []);
		if (string.IsNullOrWhiteSpace(base64)) {
			return false;
		}

		try {
			var raw = Convert.FromBase64String(base64);
			if (raw.Length != 17) {
				return false;
			}

			trust = (raw[0..4], raw[4..8], raw[8..12], raw[12..16], [raw[16]]);
			return true;
		}
		catch (FormatException) {
			return false;
		}
	}

	private static Dictionary<string, byte[]> LoadKey4Signatures(string key4Path) {
		var sigs = new Dictionary<string, byte[]>(StringComparer.Ordinal);
		var connStr = new SqliteConnectionStringBuilder {
			DataSource = key4Path,
			Mode = SqliteOpenMode.ReadOnly,
			Pooling = false
		}.ToString();

		using var conn = new SqliteConnection(connStr);
		conn.Open();
		using var cmd = conn.CreateCommand();
		cmd.CommandText = "SELECT id, item1 FROM metaData WHERE id LIKE 'sig_cert_%' AND item1 IS NOT NULL;";
		using var reader = cmd.ExecuteReader();
		while (reader.Read()) {
			var blob = ReadBlobOrNull(reader, 1);
			if (blob is not null) {
				sigs[reader.GetString(0)] = blob;
			}
		}

		return sigs;
	}

	private static long? FindObjectRowId(
		SqliteConnection conn,
		SqliteTransaction tx,
		byte[] ckoClass,
		byte[] issuerDer,
		byte[] serialAsn1) {
		using var cmd = conn.CreateCommand();
		cmd.Transaction = tx;
		cmd.CommandText = "SELECT id FROM nssPublic WHERE a0 = $a0 AND a81 = $a81 AND a82 = $a82 LIMIT 1;";
		cmd.Parameters.AddWithValue("$a0", ckoClass);
		cmd.Parameters.AddWithValue("$a81", issuerDer);
		cmd.Parameters.AddWithValue("$a82", serialAsn1);
		var result = cmd.ExecuteScalar();
		return result is null or DBNull ? null : Convert.ToInt64(result, CultureInfo.InvariantCulture);
	}

	private static long? FindPkcs11TrustObjectRowId(
		SqliteConnection conn,
		SqliteTransaction tx,
		byte[] issuerDer,
		byte[] serialAsn1,
		byte[] sha1Hash,
		byte[] sha256Hash) {
		using var cmd = conn.CreateCommand();
		cmd.Transaction = tx;
		cmd.CommandText = "SELECT id FROM nssPublic WHERE a0 = $a0 AND ((a81 = $a81 AND a82 = $a82) OR a635 = $sha1 OR a635 = $sha256) LIMIT 1;";
		cmd.Parameters.AddWithValue("$a0", CkoPkcsTrustBytes);
		cmd.Parameters.AddWithValue("$a81", issuerDer);
		cmd.Parameters.AddWithValue("$a82", serialAsn1);
		cmd.Parameters.AddWithValue("$sha1", sha1Hash);
		cmd.Parameters.AddWithValue("$sha256", sha256Hash);
		var result = cmd.ExecuteScalar();
		return result is null or DBNull ? null : Convert.ToInt64(result, CultureInfo.InvariantCulture);
	}

	private static long? FindTrustObjectRowId(
		SqliteConnection conn,
		SqliteTransaction tx,
		byte[] issuerDer,
		byte[] serialAsn1,
		byte[] sha1Hash) {
		using var cmd = conn.CreateCommand();
		cmd.Transaction = tx;
		cmd.CommandText = "SELECT id FROM nssPublic WHERE a0 = $a0 AND ((a81 = $a81 AND a82 = $a82) OR ace5363b4 = $sha1) LIMIT 1;";
		cmd.Parameters.AddWithValue("$a0", CkoTrustBytes);
		cmd.Parameters.AddWithValue("$a81", issuerDer);
		cmd.Parameters.AddWithValue("$a82", serialAsn1);
		cmd.Parameters.AddWithValue("$sha1", sha1Hash);
		var result = cmd.ExecuteScalar();
		return result is null or DBNull ? null : Convert.ToInt64(result, CultureInfo.InvariantCulture);
	}

	private static HashSet<uint> LoadUsedObjectIds(SqliteConnection conn, SqliteTransaction tx) {
		var used = new HashSet<uint>();
		using var cmd = conn.CreateCommand();
		cmd.Transaction = tx;
		cmd.CommandText = "SELECT id FROM nssPublic;";
		using var reader = cmd.ExecuteReader();
		while (reader.Read()) {
			if (!reader.IsDBNull(0)) {
				used.Add(unchecked((uint)reader.GetInt64(0)));
			}
		}

		return used;
	}

	private static uint ComputeInitialObjectId(HashSet<uint> usedIds) {
		uint max = MinObjectId - 1;
		foreach (var id in usedIds) {
			if (id >= MinObjectId && id < MaxObjectId && id > max) {
				max = id;
			}
		}

		return max + 1;
	}

	private static uint AllocateObjectId(HashSet<uint> usedIds, ref uint nextId) {
		for (var attempts = 0; attempts < 1_000_000; attempts++) {
			if (nextId < MinObjectId || nextId > MaxObjectId) {
				nextId = MinObjectId;
			}

			var candidate = nextId;
			nextId = candidate == MaxObjectId ? MinObjectId : candidate + 1;
			if (usedIds.Add(candidate)) {
				return candidate;
			}
		}

		throw new AdapterOperationException("Unable to allocate unused NSS PKCS#11 object ID.");
	}

	private static void RemoveSqliteSidecars(string dbPath) {
		string[] suffixes = ["-wal", "-shm", "-journal"];
		foreach (var suffix in suffixes) {
			var sidecar = dbPath + suffix;
			if (File.Exists(sidecar)) {
				File.Delete(sidecar);
			}
		}
	}

	private static void SetDeleteJournalMode(SqliteConnection conn) {
		using var cmd = conn.CreateCommand();
		cmd.CommandText = "PRAGMA journal_mode=DELETE;";
		_ = cmd.ExecuteScalar();
	}

	internal static byte[] ExtractRawAsn1Serial(ReadOnlySpan<byte> rawCertDer, ReadOnlySpan<byte> fallbackBigEndianSerial) {
		try {
			var reader = new AsnReader(rawCertDer.ToArray(), AsnEncodingRules.BER);
			var certSeq = reader.ReadSequence();
			var tbsSeq = certSeq.ReadSequence();
			if (tbsSeq.HasData && tbsSeq.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true))) {
				_ = tbsSeq.ReadEncodedValue();
			}

			if (tbsSeq.HasData && tbsSeq.PeekTag() == Asn1Tag.Integer) {
				return tbsSeq.ReadEncodedValue().ToArray();
			}
		}
		catch (AsnContentException) {
			// Fall back to canonical integer encoding below.
		}

		var writer = new AsnWriter(AsnEncodingRules.DER);
		var positive = new System.Numerics.BigInteger(fallbackBigEndianSerial, isUnsigned: true, isBigEndian: true);
		writer.WriteInteger(positive);
		return writer.Encode();
	}

	private static byte[]? ReadBlobOrNull(SqliteDataReader reader, int ordinal) =>
		!reader.IsDBNull(ordinal) && reader.GetValue(ordinal) is byte[] bytes ? bytes : null;

	private static byte[] ComputeHash(HashAlgorithmName algorithm, ReadOnlySpan<byte> data) {
		using var hasher = IncrementalHash.CreateHash(algorithm);
		hasher.AppendData(data);
		return hasher.GetHashAndReset();
	}

	private static byte[] ToBigEndian4(uint value) {
		var buf = new byte[4];
		BinaryPrimitives.WriteUInt32BigEndian(buf, value);
		return buf;
	}

	private static string FormatSigId(uint objId, uint attrType) =>
		string.Create(CultureInfo.InvariantCulture, $"sig_cert_{objId:x8}_{attrType:x8}");

	private static string MakeIssuerSerialKey(byte[] issuer, byte[] serial) =>
		Convert.ToHexStringLower(issuer) + ":" + Convert.ToHexStringLower(serial);
}
