using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;

using Microsoft.Data.Sqlite;

namespace RevokeCNCerts.Engines.Nss;

public enum NssKeyStatus {
	Unlocked,
	PrimaryPasswordLocked,
	MissingOrCorrupt
}

public sealed record NssKeyMaterial(
	NssKeyStatus Status,
	byte[]? SigningKey,
	string? Details = null,
	byte[]? GlobalSalt = null);

public static class NssKey4Reader {
	private const string OidPbes2 = "1.2.840.113549.1.5.13";
	private const string OidPbmac1 = "1.2.840.113549.1.5.14";
	private const string OidPbkdf2 = "1.2.840.113549.1.5.12";
	private const string OidNssLegacy3Des = "1.2.840.113549.1.12.5.1.3";
	private const string OidPkcs12Pbe3Des = "1.2.840.113549.1.12.1.3";
	private const string OidHmacWithSha1 = "1.2.840.113549.2.7";
	private const string OidHmacWithSha256 = "1.2.840.113549.2.9";
	private const string OidAes128Cbc = "2.16.840.1.101.3.4.1.2";
	private const string OidAes256Cbc = "2.16.840.1.101.3.4.1.42";

	internal enum PbeDecryptStatus {
		Success,
		WrongPassword,
		UnsupportedAlgorithm,
		CorruptAsn1
	}

	private static readonly byte[] PasswordCheckBytes = "password-check"u8.ToArray();
	private static readonly byte[] SdrKeyCkaId = [0xF8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

	public static NssKeyMaterial TryReadEmptyPasswordKey(string key4DbPath) {
		if (!File.Exists(key4DbPath)) {
			return new NssKeyMaterial(NssKeyStatus.MissingOrCorrupt, null, $"key4.db not found at '{key4DbPath}'.");
		}

		try {
			var connStr = new SqliteConnectionStringBuilder {
				DataSource = key4DbPath,
				Mode = SqliteOpenMode.ReadOnly,
				Pooling = false
			}.ToString();

			using var conn = new SqliteConnection(connStr);
			conn.Open();

			byte[]? globalSalt = null;
			byte[]? pwCheckBlob = null;

			using (var cmd = conn.CreateCommand()) {
				cmd.CommandText = "SELECT item1, item2 FROM metadata WHERE id = 'password' LIMIT 1;";
				using var reader = cmd.ExecuteReader();
				if (reader.Read()) {
					globalSalt = ReadBlobOrNull(reader, 0);
					pwCheckBlob = ReadBlobOrNull(reader, 1);
				}
			}

			if (globalSalt is null || pwCheckBlob is null) {
				return new NssKeyMaterial(NssKeyStatus.MissingOrCorrupt, null, "key4.db metadata['password'] row missing or non-BLOB.");
			}

			var checkStatus = TryDecryptPbeWithStatus(globalSalt, pwCheckBlob, out var decryptedCheck, out var detail);
			if (checkStatus == PbeDecryptStatus.WrongPassword) {
				return new NssKeyMaterial(NssKeyStatus.PrimaryPasswordLocked, null, "Primary Password is set on this NSS profile.");
			}

			if (checkStatus != PbeDecryptStatus.Success) {
				return new NssKeyMaterial(NssKeyStatus.MissingOrCorrupt, null, detail ?? "Unsupported or corrupt key4.db password-check blob.");
			}

			if (!decryptedCheck.AsSpan().SequenceEqual(PasswordCheckBytes)) {
				return new NssKeyMaterial(NssKeyStatus.PrimaryPasswordLocked, null, "Primary Password is set on this NSS profile.");
			}

			byte[]? encryptedKeyBlob = null;
			using (var cmd = conn.CreateCommand()) {
				cmd.CommandText = "SELECT a11 FROM nssPrivate WHERE a102 = $ckaId AND a11 IS NOT NULL LIMIT 1;";
				cmd.Parameters.AddWithValue("$ckaId", SdrKeyCkaId);
				using var reader = cmd.ExecuteReader();
				if (reader.Read()) {
					encryptedKeyBlob = ReadBlobOrNull(reader, 0);
				}
			}

			if (encryptedKeyBlob is null) {
				// Fallback: some NSS profiles store the primary secret key with a single nssPrivate a11 entry.
				using var cmd = conn.CreateCommand();
				cmd.CommandText = "SELECT a11 FROM nssPrivate WHERE a11 IS NOT NULL LIMIT 1;";
				using var reader = cmd.ExecuteReader();
				if (reader.Read()) {
					encryptedKeyBlob = ReadBlobOrNull(reader, 0);
				}
			}

			if (encryptedKeyBlob is null) {
				return new NssKeyMaterial(NssKeyStatus.Unlocked, null, "Profile unlocked; PBMAC1 uses globalSalt.", globalSalt);
			}

			var keyStatus = TryDecryptPbeWithStatus(globalSalt, encryptedKeyBlob, out var rawSigningKey, out var keyDetail);
			if (keyStatus != PbeDecryptStatus.Success) {
				return new NssKeyMaterial(NssKeyStatus.MissingOrCorrupt, null, keyDetail ?? "Failed to unwrap nssPrivate key blob.");
			}

			return new NssKeyMaterial(NssKeyStatus.Unlocked, rawSigningKey, null, globalSalt);
		}
		catch (SqliteException ex) {
			return new NssKeyMaterial(NssKeyStatus.MissingOrCorrupt, null, $"SQLite error reading key4.db: {ex.Message}");
		}
		catch (IOException ex) {
			return new NssKeyMaterial(NssKeyStatus.MissingOrCorrupt, null, $"I/O error reading key4.db: {ex.Message}");
		}
	}

	public static byte[] BuildPbmac1Signature(
		byte[] globalSalt,
		uint objectId,
		uint attrType,
		ReadOnlySpan<byte> attrValue) {
		var entrySalt = RandomNumberGenerator.GetBytes(32);
		const int iterations = 1;
		const int keyLen = 32;

		var macKey = DerivePbmac1Key(globalSalt, entrySalt, iterations, keyLen, HashAlgorithmName.SHA256);
		var mac = ComputeAttributeMac(macKey, objectId, attrType, attrValue, HashAlgorithmName.SHA256);

		var writer = new AsnWriter(AsnEncodingRules.DER);
		using (writer.PushSequence()) {
			using (writer.PushSequence()) {
				writer.WriteObjectIdentifier(OidPbmac1);
				using (writer.PushSequence()) {
					using (writer.PushSequence()) {
						writer.WriteObjectIdentifier(OidPbkdf2);
						using (writer.PushSequence()) {
							writer.WriteOctetString(entrySalt);
							writer.WriteInteger(iterations);
							writer.WriteInteger(keyLen);
							using (writer.PushSequence()) {
								writer.WriteObjectIdentifier(OidHmacWithSha256);
							}
						}
					}

					using (writer.PushSequence()) {
						writer.WriteObjectIdentifier(OidHmacWithSha256);
					}
				}
			}

			writer.WriteOctetString(mac);
		}

		return writer.Encode();
	}

	public static bool VerifyPbmac1Signature(
		byte[] globalSalt,
		byte[] signatureDer,
		uint objectId,
		uint attrType,
		ReadOnlySpan<byte> attrValue) {
		try {
			var root = new AsnReader(signatureDer, AsnEncodingRules.BER);
			var outerSeq = root.ReadSequence();
			var algSeq = outerSeq.ReadSequence();
			var algOid = algSeq.ReadObjectIdentifier();
			if (!string.Equals(algOid, OidPbmac1, StringComparison.Ordinal)) {
				return false;
			}

			var pbmacParams = algSeq.ReadSequence();
			var kdfSeq = pbmacParams.ReadSequence();
			if (!string.Equals(kdfSeq.ReadObjectIdentifier(), OidPbkdf2, StringComparison.Ordinal)) {
				return false;
			}

			var pbkdf2Params = kdfSeq.ReadSequence();
			var entrySalt = pbkdf2Params.ReadOctetString();
			if (!pbkdf2Params.TryReadInt32(out var iterations) || iterations <= 0) {
				return false;
			}

			var keyLen = 32;
			var prfHash = HashAlgorithmName.SHA1;
			if (pbkdf2Params.HasData && pbkdf2Params.PeekTag() == Asn1Tag.Integer) {
				if (pbkdf2Params.TryReadInt32(out var explicitLen) && explicitLen > 0) {
					keyLen = explicitLen;
				}
			}

			if (pbkdf2Params.HasData && pbkdf2Params.PeekTag() == Asn1Tag.Sequence) {
				var prfSeq = pbkdf2Params.ReadSequence();
				var prfOid = prfSeq.ReadObjectIdentifier();
				if (string.Equals(prfOid, OidHmacWithSha256, StringComparison.Ordinal)) {
					prfHash = HashAlgorithmName.SHA256;
				}
				else if (string.Equals(prfOid, OidHmacWithSha1, StringComparison.Ordinal)) {
					prfHash = HashAlgorithmName.SHA1;
				}
				else {
					return false;
				}
			}

			var macAlgSeq = pbmacParams.ReadSequence();
			var macOid = macAlgSeq.ReadObjectIdentifier();
			HashAlgorithmName macHash;
			if (string.Equals(macOid, OidHmacWithSha256, StringComparison.Ordinal)) {
				macHash = HashAlgorithmName.SHA256;
			}
			else if (string.Equals(macOid, OidHmacWithSha1, StringComparison.Ordinal)) {
				macHash = HashAlgorithmName.SHA1;
			}
			else {
				return false;
			}

			var expectedMac = outerSeq.ReadOctetString();
			var macKey = DerivePbmac1Key(globalSalt, entrySalt, iterations, keyLen, prfHash);
			var actualMac = ComputeAttributeMac(macKey, objectId, attrType, attrValue, macHash);
			return CryptographicOperations.FixedTimeEquals(actualMac, expectedMac);
		}
		catch (AsnContentException) {
			return false;
		}
		catch (CryptographicException) {
			return false;
		}
	}

	private static byte[] DerivePbmac1Key(
		byte[] globalSalt,
		byte[] entrySalt,
		int iterations,
		int keyLen,
		HashAlgorithmName prfHash) {
		byte[] pwKey;
		using (var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1)) {
			sha1.AppendData(globalSalt);
			pwKey = sha1.GetHashAndReset();
		}

		return Rfc2898DeriveBytes.Pbkdf2(pwKey, entrySalt, iterations, prfHash, keyLen);
	}

	private static byte[] ComputeAttributeMac(
		byte[] macKey,
		uint objectId,
		uint attrType,
		ReadOnlySpan<byte> attrValue,
		HashAlgorithmName macHash) {
		Span<byte> header = stackalloc byte[8];
		System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(header[..4], objectId);
		System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(header[4..], attrType);

		using var hmac = IncrementalHash.CreateHMAC(macHash, macKey);
		hmac.AppendData(header);
		hmac.AppendData(attrValue);
		return hmac.GetHashAndReset();
	}

	internal static bool TryDecryptPbe(byte[] globalSalt, byte[] encryptedPrivateKeyInfoDer, out byte[] plaintext) =>
		TryDecryptPbeWithStatus(globalSalt, encryptedPrivateKeyInfoDer, out plaintext, out _) == PbeDecryptStatus.Success;

	internal static PbeDecryptStatus TryDecryptPbeWithStatus(
		byte[] globalSalt,
		byte[] encryptedPrivateKeyInfoDer,
		out byte[] plaintext,
		out string? detail) {
		plaintext = [];
		detail = null;
		try {
			var root = new AsnReader(encryptedPrivateKeyInfoDer, AsnEncodingRules.BER);
			var outerSeq = root.ReadSequence();
			var algSeq = outerSeq.ReadSequence();
			var algOid = algSeq.ReadObjectIdentifier();
			var ciphertext = outerSeq.ReadOctetString();

			if (string.Equals(algOid, OidPbes2, StringComparison.Ordinal)) {
				return TryDecryptPbes2(globalSalt, algSeq, ciphertext, out plaintext, out detail);
			}

			if (string.Equals(algOid, OidNssLegacy3Des, StringComparison.Ordinal)) {
				return TryDecryptNssLegacy3Des(globalSalt, algSeq, ciphertext, out plaintext);
			}

			if (string.Equals(algOid, OidPkcs12Pbe3Des, StringComparison.Ordinal)) {
				return TryDecryptPkcs12Pbe3Des(algSeq, ciphertext, out plaintext);
			}

			detail = $"Unsupported NSS PBE algorithm OID '{algOid}'.";
			return PbeDecryptStatus.UnsupportedAlgorithm;
		}
		catch (AsnContentException ex) {
			detail = $"Corrupt NSS PBE ASN.1 structure: {ex.Message}";
			return PbeDecryptStatus.CorruptAsn1;
		}
		catch (CryptographicException) {
			return PbeDecryptStatus.WrongPassword;
		}
	}

	private static PbeDecryptStatus TryDecryptPbes2(
		byte[] globalSalt,
		AsnReader algSeq,
		byte[] ciphertext,
		out byte[] plaintext,
		out string? detail) {
		plaintext = [];
		detail = null;
		var pbes2Params = algSeq.ReadSequence();

		var kdfSeq = pbes2Params.ReadSequence();
		var kdfOid = kdfSeq.ReadObjectIdentifier();
		if (!string.Equals(kdfOid, OidPbkdf2, StringComparison.Ordinal)) {
			detail = $"Unsupported PBES2 KDF OID '{kdfOid}'.";
			return PbeDecryptStatus.UnsupportedAlgorithm;
		}

		var pbkdf2Params = kdfSeq.ReadSequence();
		var entrySalt = pbkdf2Params.ReadOctetString();
		if (!pbkdf2Params.TryReadInt32(out var iterations) || iterations <= 0) {
			detail = "Invalid PBKDF2 iteration count.";
			return PbeDecryptStatus.CorruptAsn1;
		}

		var keyLength = 32;
		var prfHash = HashAlgorithmName.SHA1;

		if (pbkdf2Params.HasData && pbkdf2Params.PeekTag() == Asn1Tag.Integer) {
			if (!pbkdf2Params.TryReadInt32(out var explicitLen) || explicitLen <= 0) {
				detail = "Invalid PBKDF2 key length.";
				return PbeDecryptStatus.CorruptAsn1;
			}

			keyLength = explicitLen;
		}

		if (pbkdf2Params.HasData && pbkdf2Params.PeekTag() == Asn1Tag.Sequence) {
			var prfSeq = pbkdf2Params.ReadSequence();
			var prfOid = prfSeq.ReadObjectIdentifier();
			if (string.Equals(prfOid, OidHmacWithSha256, StringComparison.Ordinal)) {
				prfHash = HashAlgorithmName.SHA256;
			}
			else if (string.Equals(prfOid, OidHmacWithSha1, StringComparison.Ordinal)) {
				prfHash = HashAlgorithmName.SHA1;
			}
			else {
				detail = $"Unsupported PBKDF2 PRF OID '{prfOid}'.";
				return PbeDecryptStatus.UnsupportedAlgorithm;
			}
		}

		var encSeq = pbes2Params.ReadSequence();
		var encOid = encSeq.ReadObjectIdentifier();
		if (string.Equals(encOid, OidAes128Cbc, StringComparison.Ordinal)) {
			keyLength = 16;
		}
		else if (!string.Equals(encOid, OidAes256Cbc, StringComparison.Ordinal)) {
			detail = $"Unsupported PBES2 cipher OID '{encOid}'.";
			return PbeDecryptStatus.UnsupportedAlgorithm;
		}

		var ivParam = encSeq.ReadOctetString();
		byte[] iv;
		if (ivParam.Length == 16) {
			iv = ivParam;
		}
		else if (ivParam.Length == 14) {
			iv = [0x04, 0x0E, .. ivParam];
		}
		else {
			detail = $"Unexpected AES-CBC IV length {ivParam.Length}.";
			return PbeDecryptStatus.CorruptAsn1;
		}

		byte[] pwKey;
		using (var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1)) {
			sha1.AppendData(globalSalt);
			pwKey = sha1.GetHashAndReset();
		}

		var aesKey = Rfc2898DeriveBytes.Pbkdf2(pwKey, entrySalt, iterations, prfHash, keyLength);
		using var aes = Aes.Create();
		aes.Key = aesKey;
		plaintext = aes.DecryptCbc(ciphertext, iv, PaddingMode.PKCS7);
		return PbeDecryptStatus.Success;
	}

	private static PbeDecryptStatus TryDecryptNssLegacy3Des(
		byte[] globalSalt,
		AsnReader algSeq,
		byte[] ciphertext,
		out byte[] plaintext) {
		plaintext = [];
		var pbeParams = algSeq.ReadSequence();
		var entrySalt = pbeParams.ReadOctetString();

		byte[] hp;
		using (var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1)) {
			sha1.AppendData(globalSalt);
			hp = sha1.GetHashAndReset();
		}

		byte[] chp;
		using (var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1)) {
			sha1.AppendData(hp);
			sha1.AppendData(entrySalt);
			chp = sha1.GetHashAndReset();
		}

		Span<byte> pes = stackalloc byte[20];
		entrySalt.AsSpan(0, Math.Min(entrySalt.Length, 20)).CopyTo(pes);

		byte[] k1;
		using (var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA1, chp)) {
			hmac.AppendData(pes);
			hmac.AppendData(entrySalt);
			k1 = hmac.GetHashAndReset();
		}

		byte[] tk;
		using (var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA1, chp)) {
			hmac.AppendData(pes);
			tk = hmac.GetHashAndReset();
		}

		byte[] k2;
		using (var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA1, chp)) {
			hmac.AppendData(tk);
			hmac.AppendData(entrySalt);
			k2 = hmac.GetHashAndReset();
		}

		Span<byte> keyAndIv = stackalloc byte[40];
		k1.CopyTo(keyAndIv[..20]);
		k2.CopyTo(keyAndIv[20..]);

		return TripleDesCbcDecryptor.TryDecryptCbcPkcs7(keyAndIv[..24], keyAndIv.Slice(32, 8), ciphertext, out plaintext)
			? PbeDecryptStatus.Success
			: PbeDecryptStatus.WrongPassword;
	}

	private static PbeDecryptStatus TryDecryptPkcs12Pbe3Des(
		AsnReader algSeq,
		byte[] ciphertext,
		out byte[] plaintext) {
		plaintext = [];
		var pbeParams = algSeq.ReadSequence();
		var salt = pbeParams.ReadOctetString();
		if (!pbeParams.TryReadInt32(out var iterations) || iterations <= 0) {
			return PbeDecryptStatus.CorruptAsn1;
		}

		// RFC 7292 Appendix B.2 with SHA-1 and empty BMP password (0x00, 0x00).
		ReadOnlySpan<byte> emptyBmpPassword = [0x00, 0x00];
		var key24 = DerivePkcs12Sha1Bytes(idByte: 1, salt, emptyBmpPassword, iterations, 24);
		var iv8 = DerivePkcs12Sha1Bytes(idByte: 2, salt, emptyBmpPassword, iterations, 8);
		return TripleDesCbcDecryptor.TryDecryptCbcPkcs7(key24, iv8, ciphertext, out plaintext)
			? PbeDecryptStatus.Success
			: PbeDecryptStatus.WrongPassword;
	}

	private static byte[] DerivePkcs12Sha1Bytes(
		byte idByte,
		ReadOnlySpan<byte> salt,
		ReadOnlySpan<byte> password,
		int iterations,
		int outputLen) {
		const int v = 64;
		const int u = 20;

		var d = new byte[v];
		Array.Fill(d, idByte);

		var sLen = salt.Length == 0 ? 0 : v * ((salt.Length + v - 1) / v);
		var pLen = password.Length == 0 ? 0 : v * ((password.Length + v - 1) / v);
		var iBuf = new byte[sLen + pLen];
		for (var i = 0; i < sLen; i++) {
			iBuf[i] = salt[i % salt.Length];
		}

		for (var i = 0; i < pLen; i++) {
			iBuf[sLen + i] = password[i % password.Length];
		}

		var result = new byte[outputLen];
		var written = 0;
		var bBuf = new byte[v];

		while (written < outputLen) {
			byte[] a;
			using (var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1)) {
				sha1.AppendData(d);
				sha1.AppendData(iBuf);
				a = sha1.GetHashAndReset();
			}

			for (var iter = 1; iter < iterations; iter++) {
				using var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
				sha1.AppendData(a);
				a = sha1.GetHashAndReset();
			}

			var toCopy = Math.Min(u, outputLen - written);
			Buffer.BlockCopy(a, 0, result, written, toCopy);
			written += toCopy;

			if (written >= outputLen) {
				break;
			}

			for (var i = 0; i < v; i++) {
				bBuf[i] = a[i % u];
			}

			for (var chunk = 0; chunk < iBuf.Length; chunk += v) {
				var carry = 1;
				for (var j = v - 1; j >= 0; j--) {
					var sum = iBuf[chunk + j] + bBuf[j] + carry;
					iBuf[chunk + j] = (byte)sum;
					carry = sum >> 8;
				}
			}
		}

		return result;
	}

	private static byte[]? ReadBlobOrNull(SqliteDataReader reader, int ordinal) =>
		!reader.IsDBNull(ordinal) && reader.GetValue(ordinal) is byte[] bytes ? bytes : null;
}