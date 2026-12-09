using System.IO.Compression;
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

	[Fact]
	public async Task UpdateAsyncDownloadsSingleCatalogZipArchiveWithoutSubdirectoryRequests() {
		using var signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var pubKeys = new Dictionary<string, string>(StringComparer.Ordinal) {
			["key-2026-primary"] = signingKey.ExportSubjectPublicKeyInfoPem()
		};

		var oldCert = EphemeralCertFactory.CreateRootCa("CN=Old Zip Root, C=CN");
		var oldEntry = EphemeralCertFactory.CreateEntry("old", "Old", "Org", oldCert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var targetDir = Path.Combine(_tempRoot, "catalog-zip");
		EphemeralCertFactory.WriteValidCatalogDirectory(targetDir, serial: 1, [(oldEntry, oldCert)]);

		var newCert = EphemeralCertFactory.CreateRootCa("CN=New Zip Root, C=CN");
		var newEntry = EphemeralCertFactory.CreateEntry("new-zip", "New Zip", "Org", newCert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var files = BuildSignedArchiveRemoteFiles(serial: 2, keyId: "key-2026-primary", signingKey, [(newEntry, newCert)]);

		var fakeHttp = new FakeCatalogHttpClient(files, rejectNestedPaths: true);
		var updater = new CatalogUpdater(fakeHttp);
		var result = await updater.UpdateAsync(
			new Uri("https://github.com/al0rid4l/RevokeCNCerts/releases/latest/download/"),
			targetDir,
			currentSerial: 1,
			new CatalogUpdateOptions(pubKeys),
			TestContext.Current.CancellationToken).ConfigureAwait(true);

		Assert.True(result.Updated);
		Assert.Equal(2, result.NewSerial);
		Assert.Equal(3, fakeHttp.RequestedRelativePaths.Count);
		Assert.Contains("release-manifest.json", fakeHttp.RequestedRelativePaths);
		Assert.Contains("release-manifest.json.sig", fakeHttp.RequestedRelativePaths);
		Assert.Contains("catalog.zip", fakeHttp.RequestedRelativePaths);

		var loaded = CatalogLoader.LoadAndVerify(targetDir);
		Assert.Equal(2, loaded.Index.Serial);
		Assert.Equal("new-zip", loaded.Entries[0].Metadata.Id);
	}

	[Fact]
	public async Task UpdateAsyncRejectsCatalogZipHashMismatchAndZipSlipAndPreservesExistingCatalog() {
		using var signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var pubKeys = new Dictionary<string, string>(StringComparer.Ordinal) {
			["key-2026-primary"] = signingKey.ExportSubjectPublicKeyInfoPem()
		};

		var oldCert = EphemeralCertFactory.CreateRootCa("CN=Intact Zip Root, C=CN");
		var oldEntry = EphemeralCertFactory.CreateEntry("intact", "Intact", "Org", oldCert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var targetDir = Path.Combine(_tempRoot, "catalog-zip-sec");
		EphemeralCertFactory.WriteValidCatalogDirectory(targetDir, serial: 1, [(oldEntry, oldCert)]);

		// Case 1: Tampered catalog.zip bytes (hash mismatch against manifest).
		var badHashFiles = BuildSignedArchiveRemoteFiles(serial: 2, keyId: "key-2026-primary", signingKey, [(oldEntry, oldCert)]);
		badHashFiles["catalog.zip"] = [1, 2, 3, 4];
		var updater1 = new CatalogUpdater(new FakeCatalogHttpClient(badHashFiles, rejectNestedPaths: true));
		await Assert.ThrowsAsync<CatalogIntegrityException>(() =>
			updater1.UpdateAsync(
				new Uri("https://github.com/al0rid4l/RevokeCNCerts/releases/latest/download/"),
				targetDir,
				currentSerial: 1,
				new CatalogUpdateOptions(pubKeys),
				TestContext.Current.CancellationToken)).ConfigureAwait(true);

		// Case 2: Signed ZipSlip archive attempting "../escaped.txt".
		var slipFiles = BuildSignedArchiveRemoteFiles(serial: 2, keyId: "key-2026-primary", signingKey, [(oldEntry, oldCert)], injectZipSlip: true);
		var updater2 = new CatalogUpdater(new FakeCatalogHttpClient(slipFiles, rejectNestedPaths: true));
		await Assert.ThrowsAsync<CatalogIntegrityException>(() =>
			updater2.UpdateAsync(
				new Uri("https://github.com/al0rid4l/RevokeCNCerts/releases/latest/download/"),
				targetDir,
				currentSerial: 1,
				new CatalogUpdateOptions(pubKeys),
				TestContext.Current.CancellationToken)).ConfigureAwait(true);

		Assert.False(File.Exists(Path.Combine(_tempRoot, "escaped.txt")));
		var stillIntact = CatalogLoader.LoadAndVerify(targetDir);
		Assert.Equal(1, stillIntact.Index.Serial);
	}

	private Dictionary<string, byte[]> BuildSignedArchiveRemoteFiles(
		int serial,
		string keyId,
		ECDsa signingKey,
		IReadOnlyList<(CertEntry Entry, GeneratedCert Cert)> items,
		bool injectZipSlip = false) {
		var staging = Path.Combine(_tempRoot, "zipbuild_" + Guid.NewGuid().ToString("N"));
		EphemeralCertFactory.WriteValidCatalogDirectory(staging, serial, items);

		var indexBytes = File.ReadAllBytes(Path.Combine(staging, "index.json"));
		var checksumBytes = File.ReadAllBytes(Path.Combine(staging, "checksums.sha256"));
		var baseRootsBytes = File.ReadAllBytes(Path.Combine(staging, "base-roots.pem"));

		byte[] zipBytes;
		using (var ms = new MemoryStream()) {
			using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true)) {
				WriteZipEntry(zip, "index.json", indexBytes);
				WriteZipEntry(zip, "checksums.sha256", checksumBytes);
				WriteZipEntry(zip, "base-roots.pem", baseRootsBytes);
				foreach (var (entry, _) in items) {
					var full = Path.Combine(staging, entry.CertPath.Replace('/', Path.DirectorySeparatorChar));
					WriteZipEntry(zip, entry.CertPath, File.ReadAllBytes(full));
				}

				if (injectZipSlip) {
					WriteZipEntry(zip, "../escaped.txt", "pwned"u8.ToArray());
				}
			}

			zipBytes = ms.ToArray();
		}

		var manifest = new ReleaseManifest(
			SchemaVersion: 1,
			Version: $"2026.12.{serial}",
			Serial: serial,
			KeyId: keyId,
			PublishedAt: new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero),
			FilesSha256: new Dictionary<string, string>(StringComparer.Ordinal) {
				["index.json"] = X509CertificateHelper.ComputeSha256Hex(indexBytes),
				["checksums.sha256"] = X509CertificateHelper.ComputeSha256Hex(checksumBytes),
				["base-roots.pem"] = X509CertificateHelper.ComputeSha256Hex(baseRootsBytes),
				["catalog.zip"] = X509CertificateHelper.ComputeSha256Hex(zipBytes)
			});

		var manifestBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(manifest, CoreJsonContext.Default.ReleaseManifest));
		var sigBytes = signingKey.SignData(manifestBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

		return new Dictionary<string, byte[]>(StringComparer.Ordinal) {
			["release-manifest.json"] = manifestBytes,
			["release-manifest.json.sig"] = Encoding.UTF8.GetBytes(Convert.ToBase64String(sigBytes)),
			["catalog.zip"] = zipBytes
		};
	}

	private static void WriteZipEntry(ZipArchive zip, string path, byte[] data) {
		var entry = zip.CreateEntry(path, CompressionLevel.Optimal);
		using var s = entry.Open();
		s.Write(data, 0, data.Length);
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

	private sealed class FakeCatalogHttpClient(IReadOnlyDictionary<string, byte[]> files, bool rejectNestedPaths = false) : ICatalogHttpClient {
		public List<string> RequestedRelativePaths { get; } = [];

		public Task<byte[]> GetBytesAsync(Uri url, CancellationToken ct) {
			var rel = url.AbsolutePath.TrimStart('/');
			const string catalogPrefix = "catalog/";
			const string ghReleasePrefix = "al0rid4l/RevokeCNCerts/releases/latest/download/";
			if (rel.StartsWith(catalogPrefix, StringComparison.Ordinal)) {
				rel = rel[catalogPrefix.Length..];
			}
			else if (rel.StartsWith(ghReleasePrefix, StringComparison.Ordinal)) {
				rel = rel[ghReleasePrefix.Length..];
			}

			RequestedRelativePaths.Add(rel);
			if (rejectNestedPaths && rel.Contains('/', StringComparison.Ordinal)) {
				return Task.FromException<byte[]>(new InvalidOperationException($"Flat asset host rejected nested path: {rel}"));
			}

			return files.TryGetValue(rel, out var bytes)
				? Task.FromResult(bytes)
				: Task.FromException<byte[]>(new FileNotFoundException($"Missing remote file: {rel}"));
		}
	}
}