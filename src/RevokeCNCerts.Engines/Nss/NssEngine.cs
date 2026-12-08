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

public sealed class NssEngine(
	INssProfileLockChecker lockChecker,
	IFileOwnershipRestorer ownershipRestorer) {
	private const uint CkoCertificate = 0x00000001;
	private const uint CkoNssTrust = 0xCE534353;
	private const uint CktNssNotTrusted = 0xCE53435A;

	private const uint CkaTrustServerAuth = 0xCE536358;
	private const uint CkaTrustEmailProtection = 0xCE536359;
	private const uint CkaTrustCodeSigning = 0xCE53635A;
	private const uint CkaTrustClientAuth = 0xCE53635B;
	private const uint CkaTrustStepUpApproved = 0xCE536360;
	private const uint CkaCertSha1Hash = 0xCE5363B4;
	private const uint CkaCertMd5Hash = 0xCE5363B5;

	private static readonly byte[] CkoCertBytes = ToBigEndian4(CkoCertificate);
	private static readonly byte[] CkoTrustBytes = ToBigEndian4(CkoNssTrust);
	private static readonly byte[] CktNotTrustedBytes = ToBigEndian4(CktNssNotTrusted);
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
					var der = (byte[])reader[0];
					var sha256 = X509CertificateHelper.ComputeSha256Hex(der);
					var sha1Hex = Convert.ToHexStringLower(ComputeHash(HashAlgorithmName.SHA1, der));
					certSha256BySha1Hex[sha1Hex] = sha256;

					if (!reader.IsDBNull(1) && !reader.IsDBNull(2)) {
						var key = MakeIssuerSerialKey((byte[])reader[1], (byte[])reader[2]);
						certSha256ByIssuerSerial[key] = sha256;
					}
				}
			}

			using (var trustCmd = conn.CreateCommand()) {
				trustCmd.CommandText = "SELECT id, a81, a82, ace536358, ace5363b4 FROM nssPublic WHERE a0 = $ckoTrust;";
				trustCmd.Parameters.AddWithValue("$ckoTrust", CkoTrustBytes);
				using var reader = trustCmd.ExecuteReader();
				while (reader.Read()) {
					var objId = unchecked((uint)reader.GetInt64(0));
					if (reader.IsDBNull(3)) {
						continue;
					}

					var serverAuth = (byte[])reader[3];
					if (!serverAuth.AsSpan().SequenceEqual(CktNotTrustedBytes)) {
						continue;
					}

					var sigKey = FormatSigId(objId, CkaTrustServerAuth);
					if (!sigs.TryGetValue(sigKey, out var sigDer)
						|| !NssKey4Reader.VerifyPbmac1Signature(keyMaterial.GlobalSalt, sigDer, objId, CkaTrustServerAuth, serverAuth)) {
						continue;
					}

					string? matchedSha256 = null;
					if (!reader.IsDBNull(4)) {
						var sha1Hex = Convert.ToHexStringLower((byte[])reader[4]);
						certSha256BySha1Hex.TryGetValue(sha1Hex, out matchedSha256);
					}

					if (matchedSha256 is null && !reader.IsDBNull(1) && !reader.IsDBNull(2)) {
						var key = MakeIssuerSerialKey((byte[])reader[1], (byte[])reader[2]);
						certSha256ByIssuerSerial.TryGetValue(key, out matchedSha256);
					}

					if (matchedSha256 is not null) {
						distrusted.Add(matchedSha256);
					}
				}
			}

			return new NssReadState(NssKeyStatus.Unlocked, distrusted);
		}
		catch (SqliteException ex) {
			return new NssReadState(NssKeyStatus.MissingOrCorrupt, empty, $"SQLite error reading cert9.db: {ex.Message}");
		}
	}

	public IReadOnlyList<string> ApplyDistrust(
		string profileDir,
		IReadOnlyList<LoadedCertEntry> toAdd,
		IReadOnlyList<string> toRemoveSha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		string adapterId,
		bool isUserScope) {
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

		if (toAdd.Count == 0 && toRemoveSha256.Count == 0) {
			return [];
		}

		_ = baselineBackup.CaptureFirstTouchIfAbsent(baselineDir, adapterId, cert9Path, isUserScope);
		_ = baselineBackup.CaptureFirstTouchIfAbsent(baselineDir, adapterId, key4Path, isUserScope);

		var added = new List<string>(toAdd.Count);
		var certConnStr = new SqliteConnectionStringBuilder { DataSource = cert9Path, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString();
		var keyConnStr = new SqliteConnectionStringBuilder { DataSource = key4Path, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString();

		using (var certConn = new SqliteConnection(certConnStr))
		using (var keyConn = new SqliteConnection(keyConnStr)) {
			certConn.Open();
			keyConn.Open();
			SetDeleteJournalMode(certConn);
			SetDeleteJournalMode(keyConn);

			using var certTx = certConn.BeginTransaction();
			using var keyTx = keyConn.BeginTransaction();

			var nextId = GetNextObjectId(certConn, certTx);

			foreach (var entry in toAdd) {
				UpsertDistrustEntry(certConn, certTx, keyConn, keyTx, keyMaterial.GlobalSalt, entry, ref nextId);
				added.Add(entry.Metadata.Sha256);
			}

			foreach (var sha in toRemoveSha256) {
				RemoveDistrustEntry(certConn, certTx, keyConn, keyTx, sha);
			}

			keyTx.Commit();
			certTx.Commit();
		}

		baselineBackup.RecordPostApplyFileHash(baselineDir, cert9Path, isUserScope);
		baselineBackup.RecordPostApplyFileHash(baselineDir, key4Path, isUserScope);

		if (isUserScope) {
			ownershipRestorer.RestoreUserOwnershipIfSudo(cert9Path);
			ownershipRestorer.RestoreUserOwnershipIfSudo(key4Path);
		}

		return added;
	}

	public void Restore(
		string profileDir,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force,
		bool isUserScope) {
		if (lockChecker.IsProfileLocked(profileDir)) {
			throw new AdapterOperationException(
				$"NSS profile '{profileDir}' is locked by a running browser process. Close the browser and retry restore.");
		}

		var cert9Path = Path.Combine(profileDir, "cert9.db");
		var key4Path = Path.Combine(profileDir, "key4.db");

		if (rawBaseline) {
			var manifest = BaselineBackupManager.LoadManifest(baselineDir);
			var fullCert9 = Path.GetFullPath(cert9Path);
			var fullKey4 = Path.GetFullPath(key4Path);
			if (manifest.Files.TryGetValue(fullCert9, out var certRec)) {
				baselineBackup.RestoreRawBaselineFile(certRec, baselineDir, force, isUserScope);
			}

			if (manifest.Files.TryGetValue(fullKey4, out var keyRec)) {
				baselineBackup.RestoreRawBaselineFile(keyRec, baselineDir, force, isUserScope);
			}

			return;
		}

		if (owned.OwnedSha256.Count == 0 || !File.Exists(cert9Path) || !File.Exists(key4Path)) {
			return;
		}

		_ = ApplyDistrust(profileDir, [], owned.OwnedSha256, baselineBackup, baselineDir, owned.AdapterId, isUserScope);
	}

	private static void UpsertDistrustEntry(
		SqliteConnection certConn,
		SqliteTransaction certTx,
		SqliteConnection keyConn,
		SqliteTransaction keyTx,
		byte[] globalSalt,
		LoadedCertEntry entry,
		ref uint nextId) {
		var rawDer = entry.Certificate.RawDer;
		using var x509 = X509CertificateLoader.LoadCertificate(rawDer);
		var issuerDer = x509.IssuerName.RawData;
		var subjectDer = x509.SubjectName.RawData;
		var serialAsn1 = EncodeAsn1Serial(x509.SerialNumberBytes.Span);
		var ckaId = ComputeHash(HashAlgorithmName.SHA1, x509.GetPublicKey());
		var sha1Hash = ComputeHash(HashAlgorithmName.SHA1, rawDer);
		var md5Hash = ComputeHash(HashAlgorithmName.MD5, rawDer);
		var labelBytes = Encoding.UTF8.GetBytes(entry.Metadata.Name);

		var existingCertId = FindObjectId(certConn, certTx, CkoCertBytes, issuerDer, serialAsn1);
		if (existingCertId is null) {
			var certId = nextId++;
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

		var existingTrustId = FindObjectId(certConn, certTx, CkoTrustBytes, issuerDer, serialAsn1);
		uint trustId;
		if (existingTrustId is not null) {
			trustId = existingTrustId.Value;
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
			updTrust.Parameters.AddWithValue("$id", (long)trustId);
			updTrust.ExecuteNonQuery();
		}
		else {
			trustId = nextId++;
			using var insTrust = certConn.CreateCommand();
			insTrust.Transaction = certTx;
			insTrust.CommandText = """
				INSERT INTO nssPublic (id, a0, a1, a2, a3, a81, a82, a170, ace536358, ace536359, ace53635a, ace53635b, ace536360, ace5363b4, ace5363b5)
				VALUES ($id, $a0, $a1, $a2, $a3, $a81, $a82, $a170, $t, $t, $t, $t, $stepUp, $sha1, $md5);
				""";
			insTrust.Parameters.AddWithValue("$id", (long)trustId);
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

		(uint AttrType, byte[] AttrVal)[] signedAttrs = [
			(CkaTrustServerAuth, CktNotTrustedBytes),
			(CkaTrustEmailProtection, CktNotTrustedBytes),
			(CkaTrustCodeSigning, CktNotTrustedBytes),
			(CkaTrustClientAuth, CktNotTrustedBytes),
			(CkaTrustStepUpApproved, FalseByte),
			(CkaCertSha1Hash, sha1Hash),
			(CkaCertMd5Hash, md5Hash)
		];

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
		}
	}

	private static void RemoveDistrustEntry(
		SqliteConnection certConn,
		SqliteTransaction certTx,
		SqliteConnection keyConn,
		SqliteTransaction keyTx,
		string targetSha256) {
		var certIdsToDelete = new List<long>();
		var issuerSerials = new List<(byte[] Issuer, byte[] Serial, byte[] Sha1)>();

		using (var cmd = certConn.CreateCommand()) {
			cmd.Transaction = certTx;
			cmd.CommandText = "SELECT id, a11, a81, a82 FROM nssPublic WHERE a0 = $ckoCert AND a11 IS NOT NULL;";
			cmd.Parameters.AddWithValue("$ckoCert", CkoCertBytes);
			using var reader = cmd.ExecuteReader();
			while (reader.Read()) {
				var der = (byte[])reader[1];
				if (string.Equals(X509CertificateHelper.ComputeSha256Hex(der), targetSha256, StringComparison.OrdinalIgnoreCase)) {
					certIdsToDelete.Add(reader.GetInt64(0));
					if (!reader.IsDBNull(2) && !reader.IsDBNull(3)) {
						issuerSerials.Add(((byte[])reader[2], (byte[])reader[3], ComputeHash(HashAlgorithmName.SHA1, der)));
					}
				}
			}
		}

		foreach (var (issuer, serial, sha1) in issuerSerials) {
			var trustIds = new List<uint>();
			using (var findTrust = certConn.CreateCommand()) {
				findTrust.Transaction = certTx;
				findTrust.CommandText = "SELECT id FROM nssPublic WHERE a0 = $ckoTrust AND ((a81 = $issuer AND a82 = $serial) OR ace5363b4 = $sha1);";
				findTrust.Parameters.AddWithValue("$ckoTrust", CkoTrustBytes);
				findTrust.Parameters.AddWithValue("$issuer", issuer);
				findTrust.Parameters.AddWithValue("$serial", serial);
				findTrust.Parameters.AddWithValue("$sha1", sha1);
				using var reader = findTrust.ExecuteReader();
				while (reader.Read()) {
					trustIds.Add(unchecked((uint)reader.GetInt64(0)));
				}
			}

			foreach (var trustId in trustIds) {
				using (var delTrust = certConn.CreateCommand()) {
					delTrust.Transaction = certTx;
					delTrust.CommandText = "DELETE FROM nssPublic WHERE id = $id;";
					delTrust.Parameters.AddWithValue("$id", (long)trustId);
					delTrust.ExecuteNonQuery();
				}

				using (var delSigs = keyConn.CreateCommand()) {
					delSigs.Transaction = keyTx;
					delSigs.CommandText = "DELETE FROM metaData WHERE id LIKE $prefix;";
					delSigs.Parameters.AddWithValue("$prefix", $"sig_cert_{trustId:x8}_%");
					delSigs.ExecuteNonQuery();
				}
			}
		}

		foreach (var certId in certIdsToDelete) {
			using var delCert = certConn.CreateCommand();
			delCert.Transaction = certTx;
			delCert.CommandText = "DELETE FROM nssPublic WHERE id = $id;";
			delCert.Parameters.AddWithValue("$id", certId);
			delCert.ExecuteNonQuery();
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
			sigs[reader.GetString(0)] = (byte[])reader[1];
		}

		return sigs;
	}

	private static uint? FindObjectId(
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
		return result is null or DBNull ? null : unchecked((uint)Convert.ToInt64(result, CultureInfo.InvariantCulture));
	}

	private static uint GetNextObjectId(SqliteConnection conn, SqliteTransaction tx) {
		using var cmd = conn.CreateCommand();
		cmd.Transaction = tx;
		cmd.CommandText = "SELECT MAX(id) FROM nssPublic;";
		var result = cmd.ExecuteScalar();
		var maxId = result is null or DBNull ? 0x10000000L : Convert.ToInt64(result, CultureInfo.InvariantCulture);
		var next = maxId < 0x10000000L ? 0x10000001u : unchecked((uint)(maxId + 1));
		return next & 0x7FFFFFFFu;
	}

	private static void SetDeleteJournalMode(SqliteConnection conn) {
		using var cmd = conn.CreateCommand();
		cmd.CommandText = "PRAGMA journal_mode=DELETE;";
		_ = cmd.ExecuteScalar();
	}

	private static byte[] EncodeAsn1Serial(ReadOnlySpan<byte> bigEndianSerial) {
		var writer = new AsnWriter(AsnEncodingRules.DER);
		var positive = new System.Numerics.BigInteger(bigEndianSerial, isUnsigned: true, isBigEndian: true);
		writer.WriteInteger(positive);
		return writer.Encode();
	}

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