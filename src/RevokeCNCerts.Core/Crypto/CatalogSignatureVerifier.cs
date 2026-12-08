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
				"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEf9V8g4q0m8bP3eS1eJ8j6k4S4wT2\n" +
				"8B4zQ2S4m4K8b2A0o2S6g8M4v6Y2k8S4w2E6g8M4v6Y2k8S4w2E6g8M4vQ==\n" +
				"-----END PUBLIC KEY-----",
			["official-2026-standby"] =
				"-----BEGIN PUBLIC KEY-----\n" +
				"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEr8S6g4M2v0Y8k6S4w2E0g8M6v4Y2\n" +
				"k0S8w6E4g2M0v8Y6k4S2w0E8g6M4v2Y0k8S6w4E2g0M8v6Y4k2S0w8E6gQ==\n" +
				"-----END PUBLIC KEY-----"
		};

	public static void VerifyManifest(
		ReadOnlySpan<byte> manifestBytes,
		string base64Signature,
		string keyId,
		IReadOnlyDictionary<string, string> trustedPublicKeysById) {
		if (string.IsNullOrWhiteSpace(keyId) || !trustedPublicKeysById.TryGetValue(keyId, out var publicKeyPem)) {
			throw new CatalogSecurityException($"Untrusted or unknown catalog signing key_id '{keyId}'.");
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