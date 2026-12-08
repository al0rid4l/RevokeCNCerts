using System.Formats.Asn1;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace RevokeCNCerts.Core.Crypto;

public sealed record LoadedCertificate(
	byte[] RawDer,
	string Sha256,
	string Sha1,
	string SpkiSha256,
	string Base64Der,
	string Subject,
	string Issuer,
	DateTimeOffset NotBefore,
	DateTimeOffset NotAfter,
	bool IsTaiwanSubject);

public static class X509CertificateHelper {
	private const string CountryOid = "2.5.4.6";
	private const string CertPemHeader = "-----BEGIN CERTIFICATE-----";
	private const string CertPemFooter = "-----END CERTIFICATE-----";

	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	public static string ComputeSha256Hex(ReadOnlySpan<byte> data) =>
		Convert.ToHexStringLower(SHA256.HashData(data));

	public static LoadedCertificate LoadPem(string pemText) {
		using var cert = X509Certificate2.CreateFromPem(pemText);
		return FromX509Certificate2(cert);
	}

	public static LoadedCertificate LoadDer(ReadOnlySpan<byte> rawDer) {
		using var cert = X509CertificateLoader.LoadCertificate(rawDer);
		return FromX509Certificate2(cert);
	}

	public static IReadOnlyList<LoadedCertificate> LoadPemBundle(string pemBundleText) {
		var results = new List<LoadedCertificate>();
		var searchFrom = 0;

		while (searchFrom < pemBundleText.Length) {
			var beginIdx = pemBundleText.IndexOf(CertPemHeader, searchFrom, StringComparison.Ordinal);
			if (beginIdx < 0) {
				break;
			}

			var endIdx = pemBundleText.IndexOf(CertPemFooter, beginIdx, StringComparison.Ordinal);
			if (endIdx < 0) {
				break;
			}

			var blockEnd = endIdx + CertPemFooter.Length;
			var block = pemBundleText.AsSpan(beginIdx, blockEnd - beginIdx);
			using var cert = X509Certificate2.CreateFromPem(block);
			results.Add(FromX509Certificate2(cert));
			searchFrom = blockEnd;
		}

		return results;
	}

	public static string ExportPem(ReadOnlySpan<byte> rawDer) =>
		PemEncoding.WriteString("CERTIFICATE", rawDer) + "\n";

	public static LoadedCertificate FromX509Certificate2(X509Certificate2 cert) {
		var rawDer = cert.RawData;
		var sha256 = Convert.ToHexStringLower(SHA256.HashData(rawDer));
		var sha1 = Convert.ToHexStringLower(cert.GetCertHash(HashAlgorithmName.SHA1));
		var spkiSha256 = Convert.ToHexStringLower(SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo()));
		var base64Der = Convert.ToBase64String(rawDer);
		var isTaiwan = HasTaiwanCountryAttribute(cert.SubjectName);

		return new LoadedCertificate(
			RawDer: rawDer,
			Sha256: sha256,
			Sha1: sha1,
			SpkiSha256: spkiSha256,
			Base64Der: base64Der,
			Subject: cert.Subject,
			Issuer: cert.Issuer,
			NotBefore: new DateTimeOffset(cert.NotBefore.ToUniversalTime(), TimeSpan.Zero),
			NotAfter: new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero),
			IsTaiwanSubject: isTaiwan);
	}

	private static bool HasTaiwanCountryAttribute(X500DistinguishedName subjectName) {
		foreach (var rdn in subjectName.EnumerateRelativeDistinguishedNames()) {
			if (!rdn.HasMultipleElements) {
				if (string.Equals(rdn.GetSingleElementType().Value, CountryOid, StringComparison.Ordinal)
					&& string.Equals(rdn.GetSingleElementValue(), "TW", StringComparison.OrdinalIgnoreCase)) {
					return true;
				}
			}
			else if (HasTaiwanInMultiValuedRdn(rdn.RawData)) {
				return true;
			}
		}

		return false;
	}

	private static bool HasTaiwanInMultiValuedRdn(ReadOnlyMemory<byte> rdnRawData) {
		var reader = new AsnReader(rdnRawData, AsnEncodingRules.BER);
		var setReader = reader.ReadSetOf();
		while (setReader.HasData) {
			var seqReader = setReader.ReadSequence();
			var oid = seqReader.ReadObjectIdentifier();
			if (string.Equals(oid, CountryOid, StringComparison.Ordinal) && seqReader.HasData) {
				var tag = seqReader.PeekTag();
				var value = seqReader.ReadCharacterString((UniversalTagNumber)tag.TagValue);
				if (string.Equals(value, "TW", StringComparison.OrdinalIgnoreCase)) {
					return true;
				}
			}
		}

		return false;
	}
}