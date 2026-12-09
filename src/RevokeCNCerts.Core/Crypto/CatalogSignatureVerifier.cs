using System.Security.Cryptography;

namespace RevokeCNCerts.Core.Crypto;

public sealed class CatalogSecurityException : Exception {
	public CatalogSecurityException() { }

	public CatalogSecurityException(string message) : base(message) { }

	public CatalogSecurityException(string message, Exception innerException) : base(message, innerException) { }
}

public sealed class CatalogDowngradeException : Exception {
	public CatalogDowngradeException() { }

	public CatalogDowngradeException(string message) : base(message) { }

	public CatalogDowngradeException(string message, Exception innerException) : base(message, innerException) { }
}

public static class CatalogSignatureVerifier {
	public static readonly IReadOnlyDictionary<string, string> BuiltInOfficialPublicKeys =
		new Dictionary<string, string>(StringComparer.Ordinal) {
			["official-2026-primary"] =
				"-----BEGIN PUBLIC KEY-----\n" +
				"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEM/xrhG08w8eC5ijMdcBVUdcOaIP3\n" +
				"gWlIjn/IzoGhcAiNhS96O8GUfQ/+U+6Ma2Qt1EkPLptczZ31yS5c5dSdsA==\n" +
				"-----END PUBLIC KEY-----",
			["official-2026-standby"] =
				"-----BEGIN PUBLIC KEY-----\n" +
				"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEC7rPm0mnpmWJc5XViAcVqLxBjvMs\n" +
				"XZs6M3uk4b958hJqBl7OhKlvrHCds1sAFbFPXV5J6zifdBKBKph5s8ltWg==\n" +
				"-----END PUBLIC KEY-----"
		};

	public static void VerifyManifest(
		ReadOnlySpan<byte> manifestBytes,
		string base64Signature,
		string keyId,
		IReadOnlyDictionary<string, string> trustedPublicKeysById,
		string? customPublicKeyPem = null) {
		string publicKeyPem;
		if (!string.IsNullOrWhiteSpace(customPublicKeyPem)) {
			publicKeyPem = customPublicKeyPem;
		}
		else if (string.IsNullOrWhiteSpace(keyId) || !trustedPublicKeysById.TryGetValue(keyId, out var builtInKey)) {
			throw new CatalogSecurityException($"Untrusted or unknown catalog signing key_id '{keyId}'.");
		}
		else {
			publicKeyPem = builtInKey;
		}

		byte[] signatureBytes;
		try {
			signatureBytes = Convert.FromBase64String(base64Signature.Trim());
		}
		catch (FormatException ex) {
			throw new CatalogSecurityException("Catalog manifest signature is not valid Base64.", ex);
		}

		try {
			using var ecdsa = ECDsa.Create();
			ecdsa.ImportFromPem(publicKeyPem);
			var valid = ecdsa.VerifyData(
				manifestBytes,
				signatureBytes,
				HashAlgorithmName.SHA256,
				DSASignatureFormat.Rfc3279DerSequence);
			if (!valid) {
				throw new CatalogSecurityException($"ECDSA P-256 signature verification failed for key_id '{keyId}'.");
			}
		}
		catch (CryptographicException ex) {
			throw new CatalogSecurityException($"Failed to verify catalog signature with key_id '{keyId}'.", ex);
		}
		catch (ArgumentException ex) {
			throw new CatalogSecurityException($"Invalid catalog signing public key for key_id '{keyId}'.", ex);
		}
	}

	public static void VerifyAntiDowngrade(int localSerial, int remoteSerial, bool allowDowngrade) {
		if (remoteSerial <= 0) {
			throw new CatalogSecurityException($"Remote catalog serial must be positive, got {remoteSerial}.");
		}

		if (localSerial > 0 && remoteSerial < localSerial && !allowDowngrade) {
			throw new CatalogDowngradeException(
				$"Refusing catalog downgrade from serial {localSerial} to {remoteSerial}. Pass --allow-downgrade to override.");
		}
	}
}