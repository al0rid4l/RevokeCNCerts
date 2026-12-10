using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Serialization;

namespace RevokeCNCerts.Tests.TestHelpers;

internal sealed record GeneratedCert(
	X509Certificate2 Certificate,
	string Pem,
	byte[] RawDer,
	string Sha256,
	string Sha1,
	string SpkiSha256,
	string Base64Der);

internal static class EphemeralCertFactory {
	public static GeneratedCert CreateRootCa(
		string subjectName,
		DateTimeOffset? notBefore = null,
		DateTimeOffset? notAfter = null,
		ECDsa? keyOverride = null) =>
		CreateRootCa(new X500DistinguishedName(subjectName), notBefore, notAfter, keyOverride);

	public static GeneratedCert CreateRootCa(
		X500DistinguishedName subject,
		DateTimeOffset? notBefore = null,
		DateTimeOffset? notAfter = null,
		ECDsa? keyOverride = null) {
		var ownsKey = keyOverride is null;
		var key = keyOverride ?? ECDsa.Create(ECCurve.NamedCurves.nistP256);
		try {
			var req = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
			req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
			req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));

			var start = notBefore ?? DateTimeOffset.UtcNow.AddDays(-30);
			var end = notAfter ?? DateTimeOffset.UtcNow.AddYears(5);
			var cert = req.CreateSelfSigned(start, end);
			return Wrap(cert);
		}
		finally {
			if (ownsKey) {
				key.Dispose();
			}
		}
	}

	public static GeneratedCert CreateCrossSignedCa(
		string subjectName,
		ECDsa subjectKey,
		X509Certificate2 issuerCert,
		DateTimeOffset? notBefore = null,
		DateTimeOffset? notAfter = null) {
		var req = new CertificateRequest(subjectName, subjectKey, HashAlgorithmName.SHA256);
		req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
		req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));

		var serial = RandomNumberGenerator.GetBytes(16);
		serial[0] &= 0x7F;
		var start = notBefore ?? DateTimeOffset.UtcNow.AddDays(-20);
		var end = notAfter ?? DateTimeOffset.UtcNow.AddYears(3);
		var cert = req.Create(issuerCert, start, end, serial);
		return Wrap(cert);
	}

	public static GeneratedCert CreateSignedTlsServerLeaf(
		string subjectName,
		X509Certificate2 issuerCertWithPrivateKey,
		DateTimeOffset? notBefore = null,
		DateTimeOffset? notAfter = null) {
		using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var req = new CertificateRequest(subjectName, leafKey, HashAlgorithmName.SHA256);
		req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
		req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
		req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));

		var serial = RandomNumberGenerator.GetBytes(16);
		serial[0] &= 0x7F;
		var start = notBefore ?? DateTimeOffset.UtcNow.AddDays(-10);
		var end = notAfter ?? DateTimeOffset.UtcNow.AddYears(1);
		var cert = req.Create(issuerCertWithPrivateKey, start, end, serial);
		return Wrap(cert);
	}

	public static GeneratedCert CreateCodeSigningLeaf(
		string subjectName,
		DateTimeOffset? notBefore = null,
		DateTimeOffset? notAfter = null) {
		using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var req = new CertificateRequest(subjectName, key, HashAlgorithmName.SHA256);
		req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
		req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
		req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));

		var start = notBefore ?? DateTimeOffset.UtcNow.AddDays(-30);
		var end = notAfter ?? DateTimeOffset.UtcNow.AddYears(2);
		var cert = req.CreateSelfSigned(start, end);
		return Wrap(cert);
	}

	public static CertEntry CreateEntry(
		string id,
		string name,
		string org,
		GeneratedCert cert,
		CertRegion region,
		CertCategory category,
		CertSeverity severity,
		CodeSigningTier? tier = null,
		IReadOnlyList<string>? platforms = null) =>
		new(
			Id: id,
			Name: name,
			Org: org,
			Sha256: cert.Sha256,
			Sha1: cert.Sha1,
			SpkiSha256: cert.SpkiSha256,
			Region: region,
			Category: category,
			Severity: severity,
			Tier: tier,
			Platforms: platforms ?? (category == CertCategory.CodeSigning ? ["windows"] : ["all"]),
			NotBefore: cert.Certificate.NotBefore.ToUniversalTime(),
			NotAfter: cert.Certificate.NotAfter.ToUniversalTime(),
			CertPath: "certs/" + cert.Sha256 + ".pem",
			Source: "TestFixture",
			Notes: "Ephemeral test cert");

	public static Dictionary<string, PresetDefinition> CreateStandardPresets() =>
		new(StringComparer.Ordinal) {
			["balanced"] = new(
				[CertRegion.Cn, CertRegion.GlobalMalicious],
				[CertCategory.RootCa, CertCategory.CrossSignedCa, CertCategory.IntermediateCa, CertCategory.OrgTls, CertCategory.CodeSigning],
				[CodeSigningTier.Intrusive]),
			["strict"] = new(
				[CertRegion.Cn, CertRegion.HkMo, CertRegion.GlobalMalicious],
				[CertCategory.RootCa, CertCategory.CrossSignedCa, CertCategory.IntermediateCa, CertCategory.LocalCa, CertCategory.OrgTls, CertCategory.CodeSigning],
				[CodeSigningTier.Intrusive, CodeSigningTier.BigTech]),
			["ca-only"] = new(
				[CertRegion.Cn, CertRegion.GlobalMalicious],
				[CertCategory.RootCa, CertCategory.CrossSignedCa, CertCategory.IntermediateCa, CertCategory.OrgTls],
				[])
		};

	public static string WriteValidCatalogDirectory(
		string catalogDir,
		int serial,
		IReadOnlyList<(CertEntry Entry, GeneratedCert Cert)> items,
		IReadOnlyList<GeneratedCert>? baseRoots = null) {
		Directory.CreateDirectory(catalogDir);
		var certsDir = Path.Combine(catalogDir, "certs");
		Directory.CreateDirectory(certsDir);

		var checksumLines = new List<string>();
		foreach (var (entry, cert) in items) {
			var relPath = entry.CertPath;
			var fullPath = Path.Combine(catalogDir, relPath.Replace('/', Path.DirectorySeparatorChar));
			Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
			var pemBytes = Encoding.UTF8.GetBytes(cert.Pem);
			File.WriteAllBytes(fullPath, pemBytes);
			checksumLines.Add(Convert.ToHexStringLower(SHA256.HashData(pemBytes)) + "  " + relPath);
		}

		var index = new CatalogIndex(1, serial, CreateStandardPresets(), [.. items.Select(static x => x.Entry)]);
		var indexBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(index, CoreJsonContext.Default.CatalogIndex));
		File.WriteAllBytes(Path.Combine(catalogDir, "index.json"), indexBytes);
		checksumLines.Add(Convert.ToHexStringLower(SHA256.HashData(indexBytes)) + "  index.json");

		var baseRootsPem = baseRoots is { Count: > 0 }
			? string.Join('\n', baseRoots.Select(static x => x.Pem.TrimEnd())) + "\n"
			: (items.Count > 0 ? items[0].Cert.Pem : "");
		var baseRootsBytes = Encoding.UTF8.GetBytes(baseRootsPem);
		File.WriteAllBytes(Path.Combine(catalogDir, "base-roots.pem"), baseRootsBytes);
		checksumLines.Add(Convert.ToHexStringLower(SHA256.HashData(baseRootsBytes)) + "  base-roots.pem");

		File.WriteAllText(Path.Combine(catalogDir, "checksums.sha256"), string.Join('\n', checksumLines) + "\n", Encoding.UTF8);
		return catalogDir;
	}

	private static GeneratedCert Wrap(X509Certificate2 cert) {
		var raw = cert.RawData;
		var sha256 = Convert.ToHexStringLower(SHA256.HashData(raw));
		var sha1 = Convert.ToHexStringLower(cert.GetCertHash(HashAlgorithmName.SHA1));
		var spkiSha256 = Convert.ToHexStringLower(SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo()));
		var pem = cert.ExportCertificatePem() + "\n";
		return new GeneratedCert(cert, pem, raw, sha256, sha1, spkiSha256, Convert.ToBase64String(raw));
	}
}