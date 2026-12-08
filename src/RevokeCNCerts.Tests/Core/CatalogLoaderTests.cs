using System.Security.Cryptography;
using System.Text;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Core;

public sealed class CatalogLoaderTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_CatTests_" + Guid.NewGuid().ToString("N"));

	public CatalogLoaderTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void LoadAndVerifyLoadsValidCatalogWithCrossSignedSpki() {
		using var sharedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var root = EphemeralCertFactory.CreateRootCa("CN=Test CN Root, O=TestCA, C=CN", keyOverride: sharedKey);
		var foreignIssuer = EphemeralCertFactory.CreateRootCa("CN=Global Issuer, O=GlobalCA, C=US");
		var crossSigned = EphemeralCertFactory.CreateCrossSignedCa("CN=Test CN Root, O=TestCA, C=CN", sharedKey, foreignIssuer.Certificate);

		var rootEntry = EphemeralCertFactory.CreateEntry("cn-test-root", "Test CN Root", "TestCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var crossEntry = EphemeralCertFactory.CreateEntry("cn-test-cross", "Test CN Cross", "TestCA", crossSigned, CertRegion.Cn, CertCategory.CrossSignedCa, CertSeverity.High);

		var dir = Path.Combine(_tempRoot, "valid");
		EphemeralCertFactory.WriteValidCatalogDirectory(dir, serial: 5, [(rootEntry, root), (crossEntry, crossSigned)]);

		var catalog = CatalogLoader.LoadAndVerify(dir);

		Assert.Equal(5, catalog.Index.Serial);
		Assert.Equal(2, catalog.Entries.Count);
		Assert.Equal(root.SpkiSha256, catalog.Entries[0].Certificate.SpkiSha256);
		Assert.Equal(root.SpkiSha256, catalog.Entries[1].Certificate.SpkiSha256);
		Assert.NotEqual(catalog.Entries[0].Certificate.Sha256, catalog.Entries[1].Certificate.Sha256);
		Assert.Equal(root.Base64Der, catalog.Entries[0].Certificate.Base64Der);
	}

	[Fact]
	public void LoadAndVerifyThrowsOnTamperedPemFile() {
		var root = EphemeralCertFactory.CreateRootCa("CN=Test CN Root, C=CN");
		var entry = EphemeralCertFactory.CreateEntry("cn-root", "Root", "Org", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var dir = Path.Combine(_tempRoot, "tampered");
		EphemeralCertFactory.WriteValidCatalogDirectory(dir, serial: 1, [(entry, root)]);

		var pemPath = Path.Combine(dir, "certs", root.Sha256 + ".pem");
		File.AppendAllText(pemPath, "\n# tampered\n", Encoding.UTF8);

		Assert.Throws<CatalogIntegrityException>(() => CatalogLoader.LoadAndVerify(dir));
	}

	[Fact]
	public void LoadAndVerifyThrowsOnTaiwanCertificate() {
		var twCert = EphemeralCertFactory.CreateRootCa("CN=TWCA Test Root, O=TWCA, C=TW");
		var entry = EphemeralCertFactory.CreateEntry("tw-root", "TWCA", "TWCA", twCert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var dir = Path.Combine(_tempRoot, "taiwan");
		EphemeralCertFactory.WriteValidCatalogDirectory(dir, serial: 1, [(entry, twCert)]);

		Assert.Throws<CatalogIntegrityException>(() => CatalogLoader.LoadAndVerify(dir));
	}

	[Fact]
	public void LoadAndVerifyThrowsOnPathTraversalCertPath() {
		var root = EphemeralCertFactory.CreateRootCa("CN=Test CN Root, C=CN");
		var baseEntry = EphemeralCertFactory.CreateEntry("cn-root", "Root", "Org", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var badEntry = baseEntry with { CertPath = "../outside.pem" };
		var dir = Path.Combine(_tempRoot, "traversal");
		Directory.CreateDirectory(dir);
		File.WriteAllText(Path.Combine(_tempRoot, "outside.pem"), root.Pem, Encoding.UTF8);
		EphemeralCertFactory.WriteValidCatalogDirectory(dir, serial: 1, [(badEntry, root)]);

		Assert.Throws<CatalogIntegrityException>(() => CatalogLoader.LoadAndVerify(dir));
	}

	[Fact]
	public void ResolveHighestValidCatalogPicksHighestValidSerialAndSkipsTamperedCandidate() {
		var root = EphemeralCertFactory.CreateRootCa("CN=Test CN Root, C=CN");
		var entry = EphemeralCertFactory.CreateEntry("cn-root", "Root", "Org", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);

		var sysDir = Path.Combine(_tempRoot, "sys");
		var userDir = Path.Combine(_tempRoot, "user");
		var tamperedDir = Path.Combine(_tempRoot, "tampered-high");

		EphemeralCertFactory.WriteValidCatalogDirectory(sysDir, serial: 5, [(entry, root)]);
		EphemeralCertFactory.WriteValidCatalogDirectory(userDir, serial: 10, [(entry, root)]);
		EphemeralCertFactory.WriteValidCatalogDirectory(tamperedDir, serial: 99, [(entry, root)]);
		File.WriteAllText(Path.Combine(tamperedDir, "certs", root.Sha256 + ".pem"), "corrupt", Encoding.UTF8);

		var resolved = CatalogLoader.ResolveHighestValidCatalog(null, null, [sysDir, userDir, tamperedDir]);
		Assert.Equal(10, resolved.Index.Serial);
		Assert.Equal(userDir, resolved.CatalogDirectory);

		Assert.Throws<CatalogIntegrityException>(() => CatalogLoader.ResolveHighestValidCatalog(tamperedDir, null, [sysDir, userDir]));
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}
}