using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Serialization;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Tools;

public sealed class CatalogBuilderToolTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_ToolTests_" + Guid.NewGuid().ToString("N"));

	public CatalogBuilderToolTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public async Task BuildCatalogScriptCorrelatesCrossSignedSpkiExcludesTaiwanAndPassesCSharpVerification() {
		var repoRoot = FindRepoRoot();
		var genKeyScript = Path.Combine(repoRoot, "tools", "GenerateSigningKey.cs");
		var buildScript = Path.Combine(repoRoot, "tools", "BuildCatalog.cs");
		Assert.True(File.Exists(genKeyScript));
		Assert.True(File.Exists(buildScript));

		// 1. Issue ephemeral certs including a foreign-issued cross-signed CA sharing CN root's EXACT public key (spki_sha256)!
		using var cnKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var cnRootReq = new CertificateRequest("CN=Ephemeral CFCA Test Root, O=CFCA, C=CN", cnKey, HashAlgorithmName.SHA256);
		cnRootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
		using var cnRootCert = cnRootReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddYears(2));

		using var foreignKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var foreignReq = new CertificateRequest("CN=Ephemeral Intl Root, O=IntlCA, C=US", foreignKey, HashAlgorithmName.SHA256);
		foreignReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
		using var foreignRootCert = foreignReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddYears(2));

		// Cross-signed CA: C=US Subject + non-CN Owner, signed by foreignRootCert, sharing cnKey (exact same spki_sha256)!
		var crossReq = new CertificateRequest("CN=Cross-Signed Bridge CA, O=GlobalBridge, C=US", cnKey, HashAlgorithmName.SHA256);
		crossReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
		using var crossCert = crossReq.Create(foreignRootCert, DateTimeOffset.UtcNow.AddDays(-5), DateTimeOffset.UtcNow.AddYears(1), [1, 2, 3, 4, 5, 6, 7, 8]);

		var hkRoot = EphemeralCertFactory.CreateRootCa("CN=Ephemeral HK Post Root, O=Hongkong Post, C=HK");
		var twRoot = EphemeralCertFactory.CreateRootCa("CN=Chunghwa ePKI Test Root, O=Chunghwa Telecom, C=TW");

		var csvPath = Path.Combine(_tempRoot, "ccadb.csv");
		var sb = new StringBuilder();
		sb.AppendLine("CA Owner,Certificate Name,Certificate Record Type,Revocation Status,PEM Info");
		AppendCsvRow(sb, "China Financial Certification Authority", "CFCA Test Root", "Root Certificate", "Not Revoked", cnRootCert.ExportCertificatePem());
		AppendCsvRow(sb, "IntlCA", "Intl Legit Root", "Root Certificate", "Not Revoked", foreignRootCert.ExportCertificatePem());
		AppendCsvRow(sb, "GlobalBridge", "Cross-Signed Bridge", "Intermediate Certificate", "Not Revoked", crossCert.ExportCertificatePem());
		AppendCsvRow(sb, "Hongkong Post", "Hongkong Post Root", "Root Certificate", "Not Revoked", hkRoot.Pem);
		AppendCsvRow(sb, "Chunghwa Telecom", "ePKI Root", "Root Certificate", "Not Revoked", twRoot.Pem);
		File.WriteAllText(csvPath, sb.ToString(), new UTF8Encoding(false));

		// 2. Generate ECDSA P-256 signing keypair using tools/GenerateSigningKey.cs
		var privKey = Path.Combine(_tempRoot, "priv.pem");
		var pubKey = Path.Combine(_tempRoot, "pub.pem");
		var keyRes = ProcessRunner.Instance.Run("dotnet", [genKeyScript, "--", "--private-out", privKey, "--public-out", pubKey], repoRoot);
		Assert.True(keyRes.ExitCode == 0, $"GenerateSigningKey.cs failed: {keyRes.StdErr} {keyRes.StdOut}");

		// 3. Build signed catalog using tools/BuildCatalog.cs
		var catalogOut = Path.Combine(_tempRoot, "out-catalog");
		var buildRes = ProcessRunner.Instance.Run(
			"dotnet",
			[
				buildScript,
				"--",
				"--ccadb-csv", csvPath,
				"--serial", "7",
				"--version", "2026.12.09",
				"--key-id", "selfhosted-test-1",
				"--signing-key", privKey,
				"--output", catalogOut
			],
			repoRoot);
		Assert.True(buildRes.ExitCode == 0, $"BuildCatalog.cs failed: {buildRes.StdErr} {buildRes.StdOut}");

		// 4. Verify using REAL C# CatalogSignatureVerifier + CatalogLoader!
		var manifestBytes = File.ReadAllBytes(Path.Combine(catalogOut, "release-manifest.json"));
		var manifest = JsonSerializer.Deserialize(manifestBytes, CoreJsonContext.Default.ReleaseManifest);
		Assert.NotNull(manifest);
		Assert.Equal(7, manifest.Serial);
		Assert.Equal("selfhosted-test-1", manifest.KeyId);

		var sigText = File.ReadAllText(Path.Combine(catalogOut, "release-manifest.json.sig"), Encoding.ASCII);
		var pubKeyPem = File.ReadAllText(pubKey, Encoding.UTF8);
		CatalogSignatureVerifier.VerifyManifest(
			manifestBytes,
			sigText,
			manifest.KeyId,
			CatalogSignatureVerifier.BuiltInOfficialPublicKeys,
			customPublicKeyPem: pubKeyPem);

		var loaded = CatalogLoader.LoadAndVerify(catalogOut);
		Assert.Equal(7, loaded.Index.Serial);
		Assert.Equal(3, loaded.Entries.Count);

		var cnSha = X509CertificateHelper.ComputeSha256Hex(cnRootCert.RawData);
		var crossSha = X509CertificateHelper.ComputeSha256Hex(crossCert.RawData);
		var foreignSha = X509CertificateHelper.ComputeSha256Hex(foreignRootCert.RawData);

		var cnEntry = Assert.Single(loaded.Entries, e => e.Metadata.Sha256 == cnSha);
		Assert.Equal(CertRegion.Cn, cnEntry.Metadata.Region);
		Assert.Equal(CertCategory.RootCa, cnEntry.Metadata.Category);

		// Cross-signed CA correlated via spki_sha256 despite non-CN Subject & Owner!
		var crossEntry = Assert.Single(loaded.Entries, e => e.Metadata.Sha256 == crossSha);
		Assert.Equal(CertRegion.Cn, crossEntry.Metadata.Region);
		Assert.Equal(CertCategory.CrossSignedCa, crossEntry.Metadata.Category);
		Assert.Equal(cnEntry.Metadata.SpkiSha256, crossEntry.Metadata.SpkiSha256);

		var hkEntry = Assert.Single(loaded.Entries, e => e.Metadata.Sha256 == hkRoot.Sha256);
		Assert.Equal(CertRegion.HkMo, hkEntry.Metadata.Region);

		// Taiwan (C=TW) and non-CN US root MUST be excluded from index.json!
		Assert.DoesNotContain(loaded.Entries, e => e.Metadata.Sha256 == twRoot.Sha256);
		Assert.DoesNotContain(loaded.Entries, e => e.Metadata.Sha256 == foreignSha);

		// Legit US root MUST be present in base-roots.pem!
		var baseRoots = X509CertificateHelper.LoadPemBundle(File.ReadAllText(loaded.BaseRootsPemPath, Encoding.UTF8));
		Assert.Contains(baseRoots, c => c.Sha256 == foreignSha);

		// 5. Verify flat-host catalog.zip round-trip with real C# CatalogUpdater!
		Assert.True(File.Exists(Path.Combine(catalogOut, "catalog.zip")));
		Assert.True(manifest.FilesSha256.ContainsKey("catalog.zip"));
		var flatAssets = new Dictionary<string, byte[]>(StringComparer.Ordinal) {
			["release-manifest.json"] = manifestBytes,
			["release-manifest.json.sig"] = File.ReadAllBytes(Path.Combine(catalogOut, "release-manifest.json.sig")),
			["catalog.zip"] = File.ReadAllBytes(Path.Combine(catalogOut, "catalog.zip"))
		};
		var downloadedDir = Path.Combine(_tempRoot, "downloaded-catalog");
		var updater = new CatalogUpdater(new FlatAssetHttpClient(flatAssets));
		var updateRes = await updater.UpdateAsync(
			new Uri("https://github.com/al0rid4l/RevokeCNCerts/releases/latest/download/"),
			downloadedDir,
			currentSerial: 0,
			new CatalogUpdateOptions(CatalogSignatureVerifier.BuiltInOfficialPublicKeys, VerifySignature: true, CustomPublicKeyPem: pubKeyPem),
			TestContext.Current.CancellationToken).ConfigureAwait(true);
		Assert.True(updateRes.Updated);
		Assert.Equal(7, updateRes.NewSerial);
		Assert.Equal(3, CatalogLoader.LoadAndVerify(downloadedDir).Entries.Count);
	}

	[Fact]
	public void BuildCatalogHandlesRfc2253EscapesWordBoundariesAndMozillaTrustFilters() {
		var repoRoot = FindRepoRoot();
		var buildScript = Path.Combine(repoRoot, "tools", "BuildCatalog.cs");

		// 1. Multi-valued RDN containing C=TW (O=TWCA+C=TW) built directly in DER for cross-platform parity -> MUST be excluded!
		var multiRdnTw = EphemeralCertFactory.CreateRootCa(BuildMultiValuedRdnTaiwanSubject());
		Assert.True(X509CertificateHelper.FromX509Certificate2(multiRdnTw.Certificate).IsTaiwanSubject);
		// 2. Quoted comma inside CN containing literal ", C=TW" while actual country is C=CN -> OpenSSL RFC2253 escapes it as \, -> MUST be included as CN!
		var escapedCommaCn = EphemeralCertFactory.CreateRootCa("""CN="CN Org, C=TW", O=CFCA, C=CN""");
		Assert.False(X509CertificateHelper.FromX509Certificate2(escapedCommaCn.Certificate).IsTaiwanSubject);
		// 3. Foreign US root whose owner name contains substring "epki" inside "EnterprisePKI" -> MUST NOT be falsely excluded as Taiwan, and MUST appear in base-roots.pem!
		var enterprisePkiUs = EphemeralCertFactory.CreateRootCa("CN=EnterprisePKI Global Root, O=EnterprisePKI, C=US");
		// 4. Official GDCA & BJCA owner names matched via owner patterns even with C=US subject!
		var gdcaCert = EphemeralCertFactory.CreateRootCa("CN=GDCA Test Root, C=US");
		var bjcaCert = EphemeralCertFactory.CreateRootCa("CN=BJCA Test Root, C=US");
		// 5. Mozilla Removed root & Email-only root -> MUST be excluded from base-roots.pem!
		var removedUs = EphemeralCertFactory.CreateRootCa("CN=Removed US Root, O=OldCA, C=US");
		var emailOnlyUs = EphemeralCertFactory.CreateRootCa("CN=Email Only US Root, O=MailCA, C=US");

		var csvPath = Path.Combine(_tempRoot, "ccadb-filters.csv");
		var sb = new StringBuilder();
		sb.AppendLine("CA Owner,Certificate Name,Certificate Record Type,Revocation Status,Mozilla Status,Trust Bits for Root Cert,PEM Info");
		AppendFullCsvRow(sb, "TWCA", "Multi RDN Taiwan", "Root Certificate", "Not Revoked", "Included", "Websites", multiRdnTw.Pem);
		AppendFullCsvRow(sb, "CFCA", "Escaped Comma CN", "Root Certificate", "Not Revoked", "Included", "Websites", escapedCommaCn.Pem);
		AppendFullCsvRow(sb, "EnterprisePKI Inc", "EnterprisePKI Global Root", "Root Certificate", "Not Revoked", "Included", "Websites", enterprisePkiUs.Pem);
		AppendFullCsvRow(sb, "Global Digital Cybersecurity Authority Co., Ltd.", "GDCA Root", "Root Certificate", "Not Revoked", "Included", "Websites", gdcaCert.Pem);
		AppendFullCsvRow(sb, "Beijing Certificate Authority", "BJCA Root", "Root Certificate", "Not Revoked", "Included", "Websites", bjcaCert.Pem);
		AppendFullCsvRow(sb, "OldCA", "Removed US Root", "Root Certificate", "Not Revoked", "Removed", "Websites", removedUs.Pem);
		AppendFullCsvRow(sb, "MailCA", "Email Only Root", "Root Certificate", "Not Revoked", "Included", "Email", emailOnlyUs.Pem);
		File.WriteAllText(csvPath, sb.ToString(), new UTF8Encoding(false));

		var catalogOut = Path.Combine(_tempRoot, "out-filters");
		var buildRes = ProcessRunner.Instance.Run(
			"dotnet",
			[
				buildScript,
				"--",
				"--ccadb-csv", csvPath,
				"--serial", "9",
				"--version", "2026.12.09",
				"--output", catalogOut
			],
			repoRoot);
		Assert.True(buildRes.ExitCode == 0, $"BuildCatalog.cs failed: {buildRes.StdErr} {buildRes.StdOut}");

		var loaded = CatalogLoader.LoadAndVerify(catalogOut);
		Assert.DoesNotContain(loaded.Entries, e => e.Metadata.Sha256 == multiRdnTw.Sha256);
		Assert.Contains(loaded.Entries, e => e.Metadata.Sha256 == escapedCommaCn.Sha256 && e.Metadata.Region == CertRegion.Cn);
		Assert.Contains(loaded.Entries, e => e.Metadata.Sha256 == gdcaCert.Sha256 && e.Metadata.Region == CertRegion.Cn);
		Assert.Contains(loaded.Entries, e => e.Metadata.Sha256 == bjcaCert.Sha256 && e.Metadata.Region == CertRegion.Cn);
		Assert.DoesNotContain(loaded.Entries, e => e.Metadata.Sha256 == enterprisePkiUs.Sha256);

		var baseRoots = X509CertificateHelper.LoadPemBundle(File.ReadAllText(loaded.BaseRootsPemPath, Encoding.UTF8));
		Assert.Contains(baseRoots, c => c.Sha256 == enterprisePkiUs.Sha256);
		Assert.DoesNotContain(baseRoots, c => c.Sha256 == removedUs.Sha256);
		Assert.DoesNotContain(baseRoots, c => c.Sha256 == emailOnlyUs.Sha256);
	}

	[Fact]
	public void BuildCatalogClassifiesSameRegionCrossSignedRootAsCrossSignedCaWithTargetRootOrg() {
		var repoRoot = FindRepoRoot();
		var buildScript = Path.Combine(repoRoot, "tools", "BuildCatalog.cs");

		using var hkKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var hkRootReq = new CertificateRequest("CN=Hongkong Post Root CA 3, O=Hongkong Post, C=HK", hkKey, HashAlgorithmName.SHA256);
		hkRootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
		using var hkRootCert = hkRootReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddYears(2));

		using var foreignKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var gsReq = new CertificateRequest("CN=GlobalSign Root CA, O=GlobalSign nv-sa, C=BE", foreignKey, HashAlgorithmName.SHA256);
		gsReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
		using var gsRootCert = gsReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddYears(2));

		// Cross-signed root: Subject retains C=HK & O=Hongkong Post + exact same SPKI, but issued by GlobalSign nv-sa as an Intermediate Certificate row!
		var crossReq = new CertificateRequest("CN=Hongkong Post Root CA 3, O=Hongkong Post, C=HK", hkKey, HashAlgorithmName.SHA256);
		crossReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
		using var crossCert = crossReq.Create(gsRootCert, DateTimeOffset.UtcNow.AddDays(-5), DateTimeOffset.UtcNow.AddYears(1), [9, 8, 7, 6, 5, 4, 3, 2]);

		// Place the cross-signed intermediate row BEFORE the self-signed root row to verify order independence!
		var csvPath = Path.Combine(_tempRoot, "ccadb-xsign-org.csv");
		var sb = new StringBuilder();
		sb.AppendLine("CA Owner,Certificate Name,Certificate Record Type,Revocation Status,PEM Info");
		AppendCsvRow(sb, "GlobalSign nv-sa", "Hongkong Post Root CA 3", "Intermediate Certificate", "Not Revoked", crossCert.ExportCertificatePem());
		AppendCsvRow(sb, "Hongkong Post", "Hongkong Post Root CA 3", "Root Certificate", "Not Revoked", hkRootCert.ExportCertificatePem());
		AppendCsvRow(sb, "GlobalSign nv-sa", "GlobalSign Root CA", "Root Certificate", "Not Revoked", gsRootCert.ExportCertificatePem());
		File.WriteAllText(csvPath, sb.ToString(), new UTF8Encoding(false));

		var catalogOut = Path.Combine(_tempRoot, "out-xsign-org");
		var buildRes = ProcessRunner.Instance.Run(
			"dotnet",
			[
				buildScript,
				"--",
				"--ccadb-csv", csvPath,
				"--serial", "10",
				"--version", "2026.12.30",
				"--output", catalogOut
			],
			repoRoot);
		Assert.True(buildRes.ExitCode == 0, $"BuildCatalog.cs failed: {buildRes.StdErr} {buildRes.StdOut}");

		var loaded = CatalogLoader.LoadAndVerify(catalogOut);
		var hkRootSha = X509CertificateHelper.ComputeSha256Hex(hkRootCert.RawData);
		var crossSha = X509CertificateHelper.ComputeSha256Hex(crossCert.RawData);

		var rootEntry = Assert.Single(loaded.Entries, e => e.Metadata.Sha256 == hkRootSha);
		var crossEntry = Assert.Single(loaded.Entries, e => e.Metadata.Sha256 == crossSha);

		Assert.Equal(CertCategory.RootCa, rootEntry.Metadata.Category);
		Assert.Equal(CertCategory.CrossSignedCa, crossEntry.Metadata.Category);
		Assert.Equal(CertRegion.HkMo, crossEntry.Metadata.Region);
		Assert.Equal("Hongkong Post", crossEntry.Metadata.Org);
		Assert.Equal(rootEntry.Metadata.SpkiSha256, crossEntry.Metadata.SpkiSha256);

		// Allowlisting --org "Hongkong Post" MUST exempt BOTH self-signed root AND cross-signed root!
		var strictPolicy = new DesiredPolicy(Preset: "strict");
		var exemptedByHk = RevocationSelector.Select(loaded, strictPolicy, new AllowlistConfig([], ["Hongkong Post"]), "linux", DateTimeOffset.UtcNow);
		Assert.Empty(exemptedByHk);

		// Allowlisting foreign issuer "GlobalSign nv-sa" MUST NOT accidentally exempt Hongkong Post's cross-signed root!
		var exemptedByGs = RevocationSelector.Select(loaded, strictPolicy, new AllowlistConfig([], ["GlobalSign nv-sa"]), "linux", DateTimeOffset.UtcNow);
		Assert.Equal(2, exemptedByGs.Count);
	}

	private static X500DistinguishedName BuildMultiValuedRdnTaiwanSubject() {
		var writer = new AsnWriter(AsnEncodingRules.DER);
		using (writer.PushSequence()) {
			using (writer.PushSetOf()) {
				using (writer.PushSequence()) {
					writer.WriteObjectIdentifier("2.5.4.10"); // O
					writer.WriteCharacterString(UniversalTagNumber.UTF8String, "TWCA");
				}

				using (writer.PushSequence()) {
					writer.WriteObjectIdentifier("2.5.4.6"); // C
					writer.WriteCharacterString(UniversalTagNumber.PrintableString, "TW");
				}
			}

			using (writer.PushSetOf()) {
				using (writer.PushSequence()) {
					writer.WriteObjectIdentifier("2.5.4.3"); // CN
					writer.WriteCharacterString(UniversalTagNumber.UTF8String, "Multi RDN Taiwan");
				}
			}
		}

		return new X500DistinguishedName(writer.Encode());
	}

	private static void AppendFullCsvRow(StringBuilder sb, string owner, string name, string recType, string revStatus, string mozStatus, string trustBits, string pem) {
		var quotedPem = "'" + pem.Trim() + "'";
		sb.Append('"').Append(owner.Replace("\"", "\"\"", StringComparison.Ordinal)).Append("\",");
		sb.Append('"').Append(name.Replace("\"", "\"\"", StringComparison.Ordinal)).Append("\",");
		sb.Append('"').Append(recType).Append("\",");
		sb.Append('"').Append(revStatus).Append("\",");
		sb.Append('"').Append(mozStatus).Append("\",");
		sb.Append('"').Append(trustBits).Append("\",");
		sb.Append('"').Append(quotedPem.Replace("\"", "\"\"", StringComparison.Ordinal)).AppendLine("\"");
	}

	private static void AppendCsvRow(StringBuilder sb, string owner, string name, string recType, string status, string pem) {
		var quotedPem = "'" + pem.Trim() + "'";
		sb.Append('"').Append(owner.Replace("\"", "\"\"", StringComparison.Ordinal)).Append("\",");
		sb.Append('"').Append(name.Replace("\"", "\"\"", StringComparison.Ordinal)).Append("\",");
		sb.Append('"').Append(recType).Append("\",");
		sb.Append('"').Append(status).Append("\",");
		sb.Append('"').Append(quotedPem.Replace("\"", "\"\"", StringComparison.Ordinal)).AppendLine("\"");
	}

	private static string FindRepoRoot() {
		var dir = new DirectoryInfo(AppContext.BaseDirectory);
		while (dir is not null) {
			if (File.Exists(Path.Combine(dir.FullName, "RevokeCNCerts.slnx"))) {
				return dir.FullName;
			}

			dir = dir.Parent;
		}

		throw new InvalidOperationException("Repository root not found.");
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed class FlatAssetHttpClient(IReadOnlyDictionary<string, byte[]> flatAssets) : ICatalogHttpClient {
		public Task<byte[]> GetBytesAsync(Uri url, CancellationToken ct) {
			const string prefix = "/al0rid4l/RevokeCNCerts/releases/latest/download/";
			var rel = url.AbsolutePath.StartsWith(prefix, StringComparison.Ordinal)
				? url.AbsolutePath[prefix.Length..]
				: url.AbsolutePath.TrimStart('/');
			if (rel.Contains('/', StringComparison.Ordinal)) {
				return Task.FromException<byte[]>(new InvalidOperationException($"Nested path rejected by flat release host: {rel}"));
			}

			return flatAssets.TryGetValue(rel, out var data)
				? Task.FromResult(data)
				: Task.FromException<byte[]>(new FileNotFoundException($"Missing flat asset: {rel}"));
		}
	}
}
