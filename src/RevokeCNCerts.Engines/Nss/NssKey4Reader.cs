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
	string? Details = null);

public static class NssKey4Reader {
	private const string OidPbes2 = "1.2.840.113549.1.5.13";
	private const string OidPbkdf2 = "1.2.840.113549.1.5.12";
	private const string OidHmacWithSha1 = "1.2.840.113549.2.7";
	private const string OidHmacWithSha256 = "1.2.840.113549.2.9";
	private const string OidAes128Cbc = "2.16.840.1.101.3.4.1.2";
	private const string OidAes256Cbc = "2.16.840.1.101.3.4.1.42";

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
				if (reader.Read() && !reader.IsDBNull(0) && !reader.IsDBNull(1)) {
					globalSalt = (byte[])reader[0];
					pwCheckBlob = (byte[])reader[1];
				}
			}

			if (globalSalt is null || pwCheckBlob is null) {
				return new NssKeyMaterial(NssKeyStatus.MissingOrCorrupt, null, "key4.db metadata['password'] row missing.");
			}

			if (!TryDecryptPbe(globalSalt, pwCheckBlob, out var decryptedCheck)
				|| !decryptedCheck.AsSpan().SequenceEqual(PasswordCheckBytes)) {
				return new NssKeyMaterial(NssKeyStatus.PrimaryPasswordLocked, null, "Primary Password is set on this NSS profile.");
			}

			byte[]? encryptedKeyBlob = null;
			using (var cmd = conn.CreateCommand()) {
				cmd.CommandText = "SELECT a11 FROM nssPrivate WHERE a102 = $ckaId AND a11 IS NOT NULL LIMIT 1;";
				cmd.Parameters.AddWithValue("$ckaId", SdrKeyCkaId);
				using var reader = cmd.ExecuteReader();
				if (reader.Read() && !reader.IsDBNull(0)) {
					encryptedKeyBlob = (byte[])reader[0];
				}
			}

			if (encryptedKeyBlob is null) {
				// Fallback: some NSS profiles store the primary secret key with a single nssPrivate a11 entry.
				using var cmd = conn.CreateCommand();
				cmd.CommandText = "SELECT a11 FROM nssPrivate WHERE a11 IS NOT NULL LIMIT 1;";
				using var reader = cmd.ExecuteReader();
				if (reader.Read() && !reader.IsDBNull(0)) {
					encryptedKeyBlob = (byte[])reader[0];
				}
			}

			if (encryptedKeyBlob is null) {
				return new NssKeyMaterial(NssKeyStatus.Unlocked, null, "Profile unlocked, no SDR key row present yet.");
			}

			if (!TryDecryptPbe(globalSalt, encryptedKeyBlob, out var rawSigningKey)) {
				return new NssKeyMaterial(NssKeyStatus.MissingOrCorrupt, null, "Failed to unwrap nssPrivate key blob.");
			}

			return new NssKeyMaterial(NssKeyStatus.Unlocked, rawSigningKey);
		}
		catch (SqliteException ex) {
			return new NssKeyMaterial(NssKeyStatus.MissingOrCorrupt, null, $"SQLite error reading key4.db: {ex.Message}");
		}
		catch (IOException ex) {
			return new NssKeyMaterial(NssKeyStatus.MissingOrCorrupt, null, $"I/O error reading key4.db: {ex.Message}");
		}
	}

	internal static bool TryDecryptPbe(byte[] globalSalt, byte[] encryptedPrivateKeyInfoDer, out byte[] plaintext) {
		plaintext = [];
		try {
			var root = new AsnReader(encryptedPrivateKeyInfoDer, AsnEncodingRules.BER);
			var outerSeq = root.ReadSequence();
			var algSeq = outerSeq.ReadSequence();
			var algOid = algSeq.ReadObjectIdentifier();
			var ciphertext = outerSeq.ReadOctetString();

			if (string.Equals(algOid, OidPbes2, StringComparison.Ordinal)) {
				return TryDecryptPbes2(globalSalt, algSeq, ciphertext, out plaintext);
			}

			return false;
		}
		catch (AsnContentException) {
			return false;
		}
		catch (CryptographicException) {
			return false;
		}
	}

	private static bool TryDecryptPbes2(byte[] globalSalt, AsnReader algSeq, byte[] ciphertext, out byte[] plaintext) {
		plaintext = [];
		var pbes2Params = algSeq.ReadSequence();

		var kdfSeq = pbes2Params.ReadSequence();
		var kdfOid = kdfSeq.ReadObjectIdentifier();
		if (!string.Equals(kdfOid, OidPbkdf2, StringComparison.Ordinal)) {
			return false;
		}

		var pbkdf2Params = kdfSeq.ReadSequence();
		var entrySalt = pbkdf2Params.ReadOctetString();
		if (!pbkdf2Params.TryReadInt32(out var iterations) || iterations <= 0) {
			return false;
		}

		var keyLength = 32;
		var prfHash = HashAlgorithmName.SHA1;

		if (pbkdf2Params.HasData && pbkdf2Params.PeekTag() == Asn1Tag.Integer) {
			if (pbkdf2Params.TryReadInt32(out var explicitLen) && explicitLen > 0) {
				keyLength = explicitLen;
			}
		}

		if (pbkdf2Params.HasData && pbkdf2Params.PeekTag() == Asn1Tag.Sequence) {
			var prfSeq = pbkdf2Params.ReadSequence();
			var prfOid = prfSeq.ReadObjectIdentifier();
			prfHash = prfOid switch {
				OidHmacWithSha256 => HashAlgorithmName.SHA256,
				OidHmacWithSha1 => HashAlgorithmName.SHA1,
				_ => HashAlgorithmName.SHA256
			};
		}

		var encSeq = pbes2Params.ReadSequence();
		var encOid = encSeq.ReadObjectIdentifier();
		if (!string.Equals(encOid, OidAes256Cbc, StringComparison.Ordinal)
			&& !string.Equals(encOid, OidAes128Cbc, StringComparison.Ordinal)) {
			return false;
		}

		if (string.Equals(encOid, OidAes128Cbc, StringComparison.Ordinal)) {
			keyLength = 16;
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
			return false;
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
		return true;
	}
}