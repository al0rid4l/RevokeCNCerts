using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;

using Microsoft.Data.Sqlite;

using RevokeCNCerts.Engines.Nss;

using Xunit;

namespace RevokeCNCerts.Tests.Engines;

public sealed class NssKey4ReaderTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_Key4Tests_" + Guid.NewGuid().ToString("N"));

	public NssKey4ReaderTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void TryReadEmptyPasswordKeyUnwrapsPbes2Aes256CbcSigningKey() {
		var key4Path = Path.Combine(_tempRoot, "key4-empty.db");
		var expectedKey = RandomNumberGenerator.GetBytes(32);
		CreateSyntheticPbes2Key4Db(key4Path, primaryPassword: "", signingKey: expectedKey, use14ByteNssIv: true);

		var material = NssKey4Reader.TryReadEmptyPasswordKey(key4Path);

		Assert.Equal(NssKeyStatus.Unlocked, material.Status);
		Assert.NotNull(material.SigningKey);
		Assert.Equal(expectedKey, material.SigningKey);
	}

	[Fact]
	public void TryReadEmptyPasswordKeyDetectsPrimaryPasswordLockedProfile() {
		var key4Path = Path.Combine(_tempRoot, "key4-locked.db");
		var expectedKey = RandomNumberGenerator.GetBytes(32);
		CreateSyntheticPbes2Key4Db(key4Path, primaryPassword: "MySecretPrimaryPassword!", signingKey: expectedKey, use14ByteNssIv: false);

		var material = NssKey4Reader.TryReadEmptyPasswordKey(key4Path);

		Assert.Equal(NssKeyStatus.PrimaryPasswordLocked, material.Status);
		Assert.Null(material.SigningKey);
	}

	[Fact]
	public void TryReadEmptyPasswordKeyReturnsMissingOrCorruptWhenAbsent() {
		var missingPath = Path.Combine(_tempRoot, "does-not-exist.db");
		var material = NssKey4Reader.TryReadEmptyPasswordKey(missingPath);
		Assert.Equal(NssKeyStatus.MissingOrCorrupt, material.Status);
	}

	[Fact]
	public void TryReadEmptyPasswordKeyReturnsMissingOrCorruptOnCorruptAsn1NotPrimaryPasswordLocked() {
		var key4Path = Path.Combine(_tempRoot, "key4-corrupt.db");
		WriteCustomPasswordMetadata(key4Path, RandomNumberGenerator.GetBytes(20), [0xFF, 0x01, 0x02]);

		var material = NssKey4Reader.TryReadEmptyPasswordKey(key4Path);

		Assert.Equal(NssKeyStatus.MissingOrCorrupt, material.Status);
	}

	[Fact]
	public void TryReadEmptyPasswordKeyReturnsMissingOrCorruptOnUnsupportedPbeOid() {
		var key4Path = Path.Combine(_tempRoot, "key4-unsupported-oid.db");
		var writer = new AsnWriter(AsnEncodingRules.DER);
		using (writer.PushSequence()) {
			using (writer.PushSequence()) {
				writer.WriteObjectIdentifier("1.2.840.113549.1.5.1"); // unsupported legacy MD2+DES
				writer.WriteNull();
			}

			writer.WriteOctetString(new byte[16]);
		}

		WriteCustomPasswordMetadata(key4Path, RandomNumberGenerator.GetBytes(20), writer.Encode());

		var material = NssKey4Reader.TryReadEmptyPasswordKey(key4Path);

		Assert.Equal(NssKeyStatus.MissingOrCorrupt, material.Status);
		Assert.Contains("1.2.840.113549.1.5.1", material.Details, StringComparison.Ordinal);
	}

	[Fact]
	public void TryReadEmptyPasswordKeyUnwrapsMozillaLegacy3DesCbc() {
		var key4Path = Path.Combine(_tempRoot, "key4-legacy-3des.db");
		var globalSalt = RandomNumberGenerator.GetBytes(20);
		var entrySalt = RandomNumberGenerator.GetBytes(20);
		var checkDer = EncryptMozillaLegacy3Des(globalSalt, entrySalt, "", "password-check"u8.ToArray());
		WriteCustomPasswordMetadata(key4Path, globalSalt, checkDer);

		var unlocked = NssKey4Reader.TryReadEmptyPasswordKey(key4Path);
		Assert.Equal(NssKeyStatus.Unlocked, unlocked.Status);

		var lockedPath = Path.Combine(_tempRoot, "key4-legacy-3des-locked.db");
		var lockedDer = EncryptMozillaLegacy3Des(globalSalt, entrySalt, "LockedPw!", "password-check"u8.ToArray());
		WriteCustomPasswordMetadata(lockedPath, globalSalt, lockedDer);

		var locked = NssKey4Reader.TryReadEmptyPasswordKey(lockedPath);
		Assert.Equal(NssKeyStatus.PrimaryPasswordLocked, locked.Status);
	}

	[Fact]
	public void TripleDesCbcDecryptorMatchesNistKnownAnswerVector() {
		// Standard FIPS 46-3 / NIST 3-key TDEA vector:
		// K1=0123456789ABCDEF, K2=23456789ABCDEF01, K3=456789ABCDEF0123
		// Plaintext="Now is t" (4E6F772069732074), IV=0000000000000000 -> ECB/CBC first block = 314F8327FA7A09A8
		var key24 = Convert.FromHexString("0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123");
		var iv8 = new byte[8];
		var plain = "Now is t"u8.ToArray();
		var ct = TripleDesCbcDecryptor.EncryptCbcPkcs7(key24, iv8, plain);

		Assert.Equal("314F8327FA7A09A8", Convert.ToHexString(ct.AsSpan(0, 8)));
		Assert.True(TripleDesCbcDecryptor.TryDecryptCbcPkcs7(key24, iv8, ct, out var decrypted));
		Assert.Equal(plain, decrypted);
	}

	[Fact]
	public void VerifyPbmac1SignatureRejectsUnknownPrfAndMacOids() {
		var globalSalt = RandomNumberGenerator.GetBytes(20);
		var writer = new AsnWriter(AsnEncodingRules.DER);
		using (writer.PushSequence()) {
			using (writer.PushSequence()) {
				writer.WriteObjectIdentifier("1.2.840.113549.1.5.14");
				using (writer.PushSequence()) {
					using (writer.PushSequence()) {
						writer.WriteObjectIdentifier("1.2.840.113549.1.5.12");
						using (writer.PushSequence()) {
							writer.WriteOctetString(RandomNumberGenerator.GetBytes(16));
							writer.WriteInteger(1);
							writer.WriteInteger(32);
							using (writer.PushSequence()) {
								writer.WriteObjectIdentifier("1.2.840.113549.2.11"); // hmacWithSHA512 (unsupported)
							}
						}
					}

					using (writer.PushSequence()) {
						writer.WriteObjectIdentifier("1.2.840.113549.2.9");
					}
				}
			}

			writer.WriteOctetString(new byte[32]);
		}

		Assert.False(NssKey4Reader.VerifyPbmac1Signature(globalSalt, writer.Encode(), 1u, 0xCE536358u, [0xCE, 0x53, 0x43, 0x5A]));
	}

	private static void WriteCustomPasswordMetadata(string key4Path, byte[] globalSalt, byte[] pwCheckBlob) {
		using var conn = new SqliteConnection($"Data Source={key4Path};Pooling=False");
		conn.Open();
		using var cmd = conn.CreateCommand();
		cmd.CommandText = """
			CREATE TABLE metadata (id PRIMARY KEY UNIQUE ON CONFLICT REPLACE, item1, item2);
			CREATE TABLE nssPrivate (id PRIMARY KEY UNIQUE ON CONFLICT ABORT, a11, a102);
			INSERT INTO metadata (id, item1, item2) VALUES ('password', $salt, $check);
			""";
		cmd.Parameters.AddWithValue("$salt", globalSalt);
		cmd.Parameters.AddWithValue("$check", pwCheckBlob);
		cmd.ExecuteNonQuery();
	}

	private static byte[] EncryptMozillaLegacy3Des(byte[] globalSalt, byte[] entrySalt, string password, byte[] plaintext) {
		byte[] hp;
		using (var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1)) {
			sha1.AppendData(globalSalt);
			sha1.AppendData(Encoding.UTF8.GetBytes(password));
			hp = sha1.GetHashAndReset();
		}

		byte[] chp;
		using (var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1)) {
			sha1.AppendData(hp);
			sha1.AppendData(entrySalt);
			chp = sha1.GetHashAndReset();
		}

		var pes = new byte[20];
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

		var keyAndIv = new byte[40];
		k1.CopyTo(keyAndIv, 0);
		k2.CopyTo(keyAndIv, 20);
		var ciphertext = TripleDesCbcDecryptor.EncryptCbcPkcs7(keyAndIv.AsSpan(0, 24), keyAndIv.AsSpan(32, 8), plaintext);

		var writer = new AsnWriter(AsnEncodingRules.DER);
		using (writer.PushSequence()) {
			using (writer.PushSequence()) {
				writer.WriteObjectIdentifier("1.2.840.113549.1.12.5.1.3");
				using (writer.PushSequence()) {
					writer.WriteOctetString(entrySalt);
					writer.WriteInteger(1);
				}
			}

			writer.WriteOctetString(ciphertext);
		}

		return writer.Encode();
	}

	internal static void CreateSyntheticPbes2Key4Db(
		string key4Path,
		string primaryPassword,
		byte[] signingKey,
		bool use14ByteNssIv) {
		var globalSalt = RandomNumberGenerator.GetBytes(20);
		var pwCheckEncrypted = EncryptNssPbes2(globalSalt, primaryPassword, "password-check"u8.ToArray(), use14ByteNssIv);
		var keyEncrypted = EncryptNssPbes2(globalSalt, primaryPassword, signingKey, use14ByteNssIv);

		using var conn = new SqliteConnection($"Data Source={key4Path};Pooling=False");
		conn.Open();
		using (var cmd = conn.CreateCommand()) {
			cmd.CommandText = """
				CREATE TABLE metadata (id PRIMARY KEY UNIQUE ON CONFLICT REPLACE, item1, item2);
				CREATE TABLE nssPrivate (id PRIMARY KEY UNIQUE ON CONFLICT ABORT, a0, a1, a2, a3, a10, a11, a12, a100, a101, a102, a103, a104, a105, a106, a107, a108, a109, a10a, a10b, a10c, a10d, a10e, a10f, a110, a111, a112, a113, a114, a115, a116, a117, a118, a119, a11a, a11b, a11c, a120, a121, a122, a123, a124, a125, a126, a127, a128, a129, a12a, a12b, a12c, a12d, a12e, a12f, a130, a131, a132, a133, a134, a135, a136, a137, a138, a139, a13a, a13b, a13c, a13d, a13e, a13f, a140, a141, a142, a143, a144, a145, a146, a147, a148, a149, a14a, a14b, a14c, a14d, a14e, a14f, a150, a151, a152, a153, a154, a155, a156, a157, a158, a159, a15a, a15b, a15c, a15d, a15e, a15f, a160, a161, a162, a163, a164, a165, a166, a167, a168, a169, a16a, a16b, a16c, a16d, a16e, a16f, a170, a171, a172, a173, a174, a175, a176, a177, a178, a179, a17a, a17b, a17c, a17d, a17e, a17f, a180, a181, a182, a183, a184, a185, a186, a187, a188, a189, a18a, a18b, a18c, a18d, a18e, a18f, a190, a191, a192, a193, a194, a195, a196, a197, a198, a199, a19a, a19b, a19c, a19d, a19e, a19f, a1a0, a1a1, a1a2, a1a3, a1a4, a1a5, a1a6, a1a7, a1a8, a1a9, a1aa, a1ab, a1ac, a1ad, a1ae, a1af, a1b0, a1b1, a1b2, a1b3, a1b4, a1b5, a1b6, a1b7, a1b8, a1b9, a1ba, a1bb, a1bc, a1bd, a1be, a1bf, a1c0, a1c1, a1c2, a1c3, a1c4, a1c5, a1c6, a1c7, a1c8, a1c9, a1ca, a1cb, a1cc, a1cd, a1ce, a1cf, a1d0, a1d1, a1d2, a1d3, a1d4, a1d5, a1d6, a1d7, a1d8, a1d9, a1da, a1db, a1dc, a1dd, a1de, a1df, a1e0, a1e1, a1e2, a1e3, a1e4, a1e5, a1e6, a1e7, a1e8, a1e9, a1ea, a1eb, a1ec, a1ed, a1ee, a1ef, a1f0, a1f1, a1f2, a1f3, a1f4, a1f5, a1f6, a1f7, a1f8, a1f9, a1fa, a1fb, a1fc, a1fd, a1fe, a1ff);
				""";
			cmd.ExecuteNonQuery();
		}

		using (var cmd = conn.CreateCommand()) {
			cmd.CommandText = "INSERT INTO metadata (id, item1, item2) VALUES ('password', $salt, $check);";
			cmd.Parameters.AddWithValue("$salt", globalSalt);
			cmd.Parameters.AddWithValue("$check", pwCheckEncrypted);
			cmd.ExecuteNonQuery();
		}

		var sdrCkaId = new byte[] { 0xF8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
		using (var cmd = conn.CreateCommand()) {
			cmd.CommandText = "INSERT INTO nssPrivate (id, a11, a102) VALUES (1, $encKey, $ckaId);";
			cmd.Parameters.AddWithValue("$encKey", keyEncrypted);
			cmd.Parameters.AddWithValue("$ckaId", sdrCkaId);
			cmd.ExecuteNonQuery();
		}
	}

	private static byte[] EncryptNssPbes2(byte[] globalSalt, string password, byte[] plaintext, bool use14ByteNssIv) {
		var entrySalt = RandomNumberGenerator.GetBytes(32);
		const int iterations = 1000;
		var ivRaw = use14ByteNssIv ? RandomNumberGenerator.GetBytes(14) : RandomNumberGenerator.GetBytes(16);
		var fullIv = use14ByteNssIv ? [0x04, 0x0E, .. ivRaw] : ivRaw;

		byte[] pwKey;
		using (var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1)) {
			sha1.AppendData(globalSalt);
			sha1.AppendData(Encoding.UTF8.GetBytes(password));
			pwKey = sha1.GetHashAndReset();
		}

		var aesKey = Rfc2898DeriveBytes.Pbkdf2(pwKey, entrySalt, iterations, HashAlgorithmName.SHA256, 32);
		using var aes = Aes.Create();
		aes.Key = aesKey;
		var ciphertext = aes.EncryptCbc(plaintext, fullIv, PaddingMode.PKCS7);

		var writer = new AsnWriter(AsnEncodingRules.DER);
		using (writer.PushSequence()) {
			using (writer.PushSequence()) {
				writer.WriteObjectIdentifier("1.2.840.113549.1.5.13"); // PBES2
				using (writer.PushSequence()) {
					using (writer.PushSequence()) {
						writer.WriteObjectIdentifier("1.2.840.113549.1.5.12"); // PBKDF2
						using (writer.PushSequence()) {
							writer.WriteOctetString(entrySalt);
							writer.WriteInteger(iterations);
							writer.WriteInteger(32);
							using (writer.PushSequence()) {
								writer.WriteObjectIdentifier("1.2.840.113549.2.9"); // hmacWithSHA256
							}
						}
					}

					using (writer.PushSequence()) {
						writer.WriteObjectIdentifier("2.16.840.1.101.3.4.1.42"); // aes256-CBC
						writer.WriteOctetString(ivRaw);
					}
				}
			}

			writer.WriteOctetString(ciphertext);
		}

		return writer.Encode();
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}
}