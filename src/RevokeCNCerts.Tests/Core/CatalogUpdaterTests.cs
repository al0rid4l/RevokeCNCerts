using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Serialization;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Core;

public sealed class CatalogUpdaterTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_UpdTests_" + Guid.NewGuid().ToString("N"));

	public CatalogUpdaterTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public async Task UpdateAsyncVerifiesSignatureAndAtomicallySwapsCatalog() {
		using var signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var pubKeys = new Dictionary<string, string>(StringComparer.Ordinal) {
			["key-2026-primary"] = signingKey.ExportSubjectPublicKeyInfoPem()
		};

		var oldCert = EphemeralCertFactory.CreateRootCa("CN=Old Root, C=CN");
		var oldEntry = EphemeralCertFactory.CreateEntry("old", "Old", "Org", oldCert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var targetDir = Path.Combine(_tempRoot, "catalog");
		EphemeralCertFactory.WriteValidCatalogDirectory(targetDir, serial: 1, [(oldEntry, oldCert)]);

		var newCert = EphemeralCertFactory.CreateRootCa("CN=New Root, C=CN");
		var newEntry = EphemeralCertFactory.CreateEntry("new", "New", "Org", newCert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var files = BuildSignedRemoteFiles(serial: 2, keyId: "key-2026-primary", signingKey, [(newEntry, newCert)]);

		var updater = new CatalogUpdater(new FakeCatalogHttpClient(files));
		var result = await updater.UpdateAsync(
			new Uri("https://mirror.invalid/catalog/"),
			targetDir,
			currentSerial: 1,
			new CatalogUpdateOptions(pubKeys),
			TestContext.Current.CancellationToken).ConfigureAwait(true);

		Assert.True(result.Updated);
		Assert.Equal(1, result.PreviousSerial);
		Assert.Equal(2, result.NewSerial);
		Assert.Empty(result.Warnings);
		Assert.True(Directory.Exists(targetDir + ".prev"));

		var loaded = CatalogLoader.LoadAndVerify(targetDir);
		Assert.Equal(2, loaded.Index.Serial);
		Assert.Equal("new", loaded.Entries[0].Metadata.Id);
	}

	[Fact]
	public async Task UpdateAsyncRejectsForgedSignatureAndLeavesExistingCatalogUntouched() {
		using var trustedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using var attackerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var pubKeys = new Dictionary<string, string>(StringComparer.Ordinal) {
			["key-2026-primary"] = trustedKey.ExportSubjectPublicKeyInfoPem()
		};

		var oldCert = EphemeralCertFactory.CreateRootCa("CN=Old Root, C=CN");
		var oldEntry = EphemeralCertFactory.CreateEntry("old", "Old", "Org", oldCert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var targetDir = Path.Combine(_tempRoot, "catalog-forged");
		EphemeralCertFactory.WriteValidCatalogDirectory(targetDir, serial: 1, [(oldEntry, oldCert)]);

		var files = BuildSignedRemoteFiles(serial: 2, keyId: "key-2026-primary", attackerKey, [(oldEntry, oldCert)]);
		var updater = new CatalogUpdater(new FakeCatalogHttpClient(files));

		await Assert.ThrowsAsync<CatalogSecurityException>(() =>
			updater.UpdateAsync(
				new Uri("https://mirror.invalid/catalog/"),
				targetDir,
				currentSerial: 1,
				new CatalogUpdateOptions(pubKeys),
				TestContext.Current.CancellationToken)).ConfigureAwait(true);

		var stillOld = CatalogLoader.LoadAndVerify(targetDir);
		Assert.Equal(1, stillOld.Index.Serial);
	}

	[Fact]
	public async Task UpdateAsyncRejectsDowngradeUnlessAllowed() {
		using var signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var pubKeys = new Dictionary<string, string>(StringComparer.Ordinal) {
			["key-2026-primary"] = signingKey.ExportSubjectPublicKeyInfoPem()
		};

		var cert = EphemeralCertFactory.CreateRootCa("CN=Root, C=CN");
		var entry = EphemeralCertFactory.CreateEntry("r", "Root", "Org", cert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var targetDir = Path.Combine(_tempRoot, "catalog-downgrade");
		EphemeralCertFactory.WriteValidCatalogDirectory(targetDir, serial: 10, [(entry, cert)]);

		var files = BuildSignedRemoteFiles(serial: 5, keyId: "key-2026-primary", signingKey, [(entry, cert)]);
		var updater = new CatalogUpdater(new FakeCatalogHttpClient(files));

		await Assert.ThrowsAsync<CatalogDowngradeException>(() =>
			updater.UpdateAsync(
				new Uri("https://mirror.invalid/catalog/"),
				targetDir,
				currentSerial: 10,
				new CatalogUpdateOptions(pubKeys, VerifySignature: true, AllowDowngrade: false),
				TestContext.Current.CancellationToken)).ConfigureAwait(true);

		var allowed = await updater.UpdateAsync(
			new Uri("https://mirror.invalid/catalog/"),
			targetDir,
			currentSerial: 10,
			new CatalogUpdateOptions(pubKeys, VerifySignature: true, AllowDowngrade: true),
			TestContext.Current.CancellationToken).ConfigureAwait(true);

		Assert.True(allowed.Updated);
		Assert.Equal(5, allowed.NewSerial);
	}

	[Fact]
	public async Task UpdateAsyncReturnsNotUpdatedWhenSerialMatches() {
		using var signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var pubKeys = new Dictionary<string, string>(StringComparer.Ordinal) {
			["key-2026-primary"] = signingKey.ExportSubjectPublicKeyInfoPem()
		};

		var cert = EphemeralCertFactory.CreateRootCa("CN=Root, C=CN");
		var entry = EphemeralCertFactory.CreateEntry("r", "Root", "Org", cert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var targetDir = Path.Combine(_tempRoot, "catalog-same");
		EphemeralCertFactory.WriteValidCatalogDirectory(targetDir, serial: 7, [(entry, cert)]);

		var files = BuildSignedRemoteFiles(serial: 7, keyId: "key-2026-primary", signingKey, [(entry, cert)]);
		var updater = new CatalogUpdater(new FakeCatalogHttpClient(files));

		var result = await updater.UpdateAsync(
			new Uri("https://mirror.invalid/catalog/"),
			targetDir,
			currentSerial: 7,
			new CatalogUpdateOptions(pubKeys),
			TestContext.Current.CancellationToken).ConfigureAwait(true);

		Assert.False(result.Updated);
		Assert.Equal(7, result.NewSerial);
	}

	[Fact]
	public async Task UpdateAsyncAbortsOnTamperedRemotePemAndPreservesExistingCatalog() {
		using var signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var pubKeys = new Dictionary<string, string>(StringComparer.Ordinal) {
			["key-2026-primary"] = signingKey.ExportSubjectPublicKeyInfoPem()
		};

		var cert = EphemeralCertFactory.CreateRootCa("CN=Root, C=CN");
		var entry = EphemeralCertFactory.CreateEntry("r", "Root", "Org", cert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var targetDir = Path.Combine(_tempRoot, "catalog-tampered");
		EphemeralCertFactory.WriteValidCatalogDirectory(targetDir, serial: 1, [(entry, cert)]);

		var files = BuildSignedRemoteFiles(serial: 2, keyId: "key-2026-primary", signingKey, [(entry, cert)]);
		files[entry.CertPath] = Encoding.UTF8.GetBytes("TAMPERED PEM");

		var updater = new CatalogUpdater(new FakeCatalogHttpClient(files));
		await Assert.ThrowsAsync<CatalogIntegrityException>(() =>
			updater.UpdateAsync(
				new Uri("https://mirror.invalid/catalog/"),
				targetDir,
				currentSerial: 1,
				new CatalogUpdateOptions(pubKeys),
				TestContext.Current.CancellationToken)).ConfigureAwait(true);

		var intact = CatalogLoader.LoadAndVerify(targetDir);
		Assert.Equal(1, intact.Index.Serial);
	}

	[Fact]
	public async Task UpdateAsyncAllowsFreshBootstrapAndCustomUnsignedMirrorWithWarning() {
		using var signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var cert = EphemeralCertFactory.CreateRootCa("CN=Fresh Root, C=CN");
		var entry = EphemeralCertFactory.CreateEntry("fresh", "Fresh", "Org", cert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var targetDir = Path.Combine(_tempRoot, "catalog-fresh");

		var files = BuildSignedRemoteFiles(serial: 3, keyId: "untrusted", signingKey, [(entry, cert)]);
		var updater = new CatalogUpdater(new FakeCatalogHttpClient(files));

		var result = await updater.UpdateAsync(
			new Uri("https://custom.invalid/catalog/"),
			targetDir,
			currentSerial: 0,
			new CatalogUpdateOptions(new Dictionary<string, string>(StringComparer.Ordinal), VerifySignature: false),
			TestContext.Current.CancellationToken).ConfigureAwait(true);

		Assert.True(result.Updated);
		Assert.Equal(3, result.NewSerial);
		Assert.NotEmpty(result.Warnings);
	}

	private Dictionary<string, byte[]> BuildSignedRemoteFiles(
		int serial,
		string keyId,
		ECDsa signingKey,
		IReadOnlyList<(CertEntry Entry, GeneratedCert Cert)> items) {
		var staging = Path.Combine(_tempRoot, "build_" + Guid.NewGuid().ToString("N"));
		EphemeralCertFactory.WriteValidCatalogDirectory(staging, serial, items);

		var map = new Dictionary<string, byte[]>(StringComparer.Ordinal);
		var indexBytes = File.ReadAllBytes(Path.Combine(staging, "index.json"));
		var checksumBytes = File.ReadAllBytes(Path.Combine(staging, "checksums.sha256"));
		var baseRootsBytes = File.ReadAllBytes(Path.Combine(staging, "base-roots.pem"));

		map["index.json"] = indexBytes;
		map["checksums.sha256"] = checksumBytes;
		map["base-roots.pem"] = baseRootsBytes;

		foreach (var (entry, _) in items) {
			var full = Path.Combine(staging, entry.CertPath.Replace('/', Path.DirectorySeparatorChar));
			map[entry.CertPath] = File.ReadAllBytes(full);
		}

		var manifest = new ReleaseManifest(
			SchemaVersion: 1,
			Version: $"2026.12.{serial}",
			Serial: serial,
			KeyId: keyId,
			PublishedAt: new DateTimeOffset(2026, 12, 8, 0, 0, 0, TimeSpan.Zero),
			FilesSha256: new Dictionary<string, string>(StringComparer.Ordinal) {
				["index.json"] = X509CertificateHelper.ComputeSha256Hex(indexBytes),
				["checksums.sha256"] = X509CertificateHelper.ComputeSha256Hex(checksumBytes),
				["base-roots.pem"] = X509CertificateHelper.ComputeSha256Hex(baseRootsBytes)
			});

		var manifestBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(manifest, CoreJsonContext.Default.ReleaseManifest));
		var sigBytes = signingKey.SignData(manifestBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

		map["release-manifest.json"] = manifestBytes;
		map["release-manifest.json.sig"] = Encoding.UTF8.GetBytes(Convert.ToBase64String(sigBytes));
		return map;
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed class FakeCatalogHttpClient(IReadOnlyDictionary<string, byte[]> files) : ICatalogHttpClient {
		public Task<byte[]> GetBytesAsync(Uri url, CancellationToken ct) {
			var rel = url.AbsolutePath.TrimStart('/');
			const string prefix = "catalog/";
			if (rel.StartsWith(prefix, StringComparison.Ordinal)) {
				rel = rel[prefix.Length..];
			}

			return files.TryGetValue(rel, out var bytes)
				? Task.FromResult(bytes)
				: Task.FromException<byte[]>(new FileNotFoundException($"Missing remote file: {rel}"));
		}
	}
}