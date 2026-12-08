using System.Text;
using System.Text.Json;

using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Serialization;
using RevokeCNCerts.Core.Storage;

namespace RevokeCNCerts.Core.Catalog;

public sealed record CatalogUpdateOptions(
	IReadOnlyDictionary<string, string> TrustedPublicKeysById,
	bool VerifySignature = true,
	bool AllowDowngrade = false,
	string? CustomPublicKeyPem = null,
	bool IsUserScope = false);

public sealed record CatalogUpdateResult(
	int PreviousSerial,
	int NewSerial,
	bool Updated,
	string ActiveCatalogDir,
	IReadOnlyList<string> Warnings);

public sealed class CatalogUpdater(ICatalogHttpClient http, IFileOwnershipRestorer? ownershipRestorer = null) {
	private static readonly string[] RequiredManifestFiles = ["index.json", "checksums.sha256", "base-roots.pem"];
	private readonly IFileOwnershipRestorer _ownershipRestorer = ownershipRestorer ?? NoOpFileOwnershipRestorer.Instance;

	public async Task<CatalogUpdateResult> UpdateAsync(
		Uri baseUrl,
		string targetCatalogDir,
		int currentSerial,
		CatalogUpdateOptions options,
		CancellationToken ct) {
		var normalizedBase = EnsureTrailingSlash(baseUrl);
		var warnings = new List<string>();

		var manifestBytes = await http.GetBytesAsync(new Uri(normalizedBase, "release-manifest.json"), ct).ConfigureAwait(false);
		ReleaseManifest manifest;
		try {
			manifest = JsonSerializer.Deserialize(manifestBytes, CoreJsonContext.Default.ReleaseManifest)
				?? throw new CatalogIntegrityException("release-manifest.json deserialized to null.");
		}
		catch (JsonException ex) {
			throw new CatalogIntegrityException("Failed to parse release-manifest.json.", ex);
		}

		byte[]? sigBytes = null;
		if (options.VerifySignature) {
			sigBytes = await http.GetBytesAsync(new Uri(normalizedBase, "release-manifest.json.sig"), ct).ConfigureAwait(false);
			var sigText = Encoding.UTF8.GetString(sigBytes);
			CatalogSignatureVerifier.VerifyManifest(
				manifestBytes,
				sigText,
				manifest.KeyId,
				options.TrustedPublicKeysById,
				options.CustomPublicKeyPem);
		}
		else {
			warnings.Add("Signature verification is disabled (verify_signature=false). Proceeding without cryptographic authenticity check.");
		}

		CatalogSignatureVerifier.VerifyAntiDowngrade(currentSerial, manifest.Serial, options.AllowDowngrade);

		var fullTargetDir = Path.GetFullPath(targetCatalogDir);
		if (currentSerial > 0 && manifest.Serial == currentSerial && Directory.Exists(fullTargetDir)) {
			return new CatalogUpdateResult(currentSerial, manifest.Serial, Updated: false, fullTargetDir, warnings);
		}

		var parentDir = Path.GetDirectoryName(fullTargetDir)
			?? throw new CatalogIntegrityException($"Cannot resolve parent directory for '{fullTargetDir}'.");
		FileOwnershipHelper.EnsureUserDirectoryOwned(parentDir, _ownershipRestorer, options.IsUserScope);

		var stagingDir = Path.Combine(parentDir, Path.GetFileName(fullTargetDir) + ".staging." + Guid.NewGuid().ToString("N"));
		Directory.CreateDirectory(stagingDir);

		try {
			await File.WriteAllBytesAsync(Path.Combine(stagingDir, "release-manifest.json"), manifestBytes, ct).ConfigureAwait(false);
			if (sigBytes is not null) {
				await File.WriteAllBytesAsync(Path.Combine(stagingDir, "release-manifest.json.sig"), sigBytes, ct).ConfigureAwait(false);
			}

			byte[]? indexBytes = null;
			foreach (var fileName in RequiredManifestFiles) {
				if (!manifest.FilesSha256.TryGetValue(fileName, out var expectedHash)) {
					throw new CatalogIntegrityException($"release-manifest.json is missing required file hash for '{fileName}'.");
				}

				var fileBytes = await http.GetBytesAsync(new Uri(normalizedBase, fileName), ct).ConfigureAwait(false);
				var actualHash = X509CertificateHelper.ComputeSha256Hex(fileBytes);
				if (!string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase)) {
					throw new CatalogIntegrityException(
						$"Manifest hash mismatch for '{fileName}': expected={expectedHash}, actual={actualHash}.");
				}

				await File.WriteAllBytesAsync(Path.Combine(stagingDir, fileName), fileBytes, ct).ConfigureAwait(false);
				if (string.Equals(fileName, "index.json", StringComparison.Ordinal)) {
					indexBytes = fileBytes;
				}
			}

			if (indexBytes is null) {
				throw new CatalogIntegrityException("index.json was not downloaded.");
			}

			var index = JsonSerializer.Deserialize(indexBytes, CoreJsonContext.Default.CatalogIndex)
				?? throw new CatalogIntegrityException("index.json deserialized to null.");

			if (index.Serial != manifest.Serial) {
				throw new CatalogIntegrityException(
					$"Serial mismatch between release-manifest.json ({manifest.Serial}) and index.json ({index.Serial}).");
			}

			var stagingWithSep = stagingDir.EndsWith(Path.DirectorySeparatorChar)
				? stagingDir
				: stagingDir + Path.DirectorySeparatorChar;
			var pathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

			foreach (var entry in index.Entries) {
				var normalizedRel = entry.CertPath.Replace('\\', '/');
				if (Path.IsPathRooted(entry.CertPath) || normalizedRel.StartsWith('/') || normalizedRel.Split('/').Contains("..", StringComparer.Ordinal)) {
					throw new CatalogIntegrityException($"Rejected unsafe cert_path '{entry.CertPath}' in remote index.json.");
				}

				var destPath = Path.GetFullPath(Path.Combine(stagingDir, normalizedRel.Replace('/', Path.DirectorySeparatorChar)));
				if (!destPath.StartsWith(stagingWithSep, pathComparison)) {
					throw new CatalogIntegrityException($"cert_path escapes staging directory: '{entry.CertPath}'.");
				}

				var destParent = Path.GetDirectoryName(destPath);
				if (!string.IsNullOrEmpty(destParent)) {
					Directory.CreateDirectory(destParent);
				}

				var pemBytes = await http.GetBytesAsync(new Uri(normalizedBase, normalizedRel), ct).ConfigureAwait(false);
				await File.WriteAllBytesAsync(destPath, pemBytes, ct).ConfigureAwait(false);
			}

			_ = CatalogLoader.LoadAndVerify(stagingDir);

			SwapAtomically(stagingDir, fullTargetDir);
			FileOwnershipHelper.RestoreTreeOwnershipIfSudo(fullTargetDir, _ownershipRestorer, options.IsUserScope);
			if (Directory.Exists(fullTargetDir + ".prev")) {
				FileOwnershipHelper.RestoreTreeOwnershipIfSudo(fullTargetDir + ".prev", _ownershipRestorer, options.IsUserScope);
			}

			return new CatalogUpdateResult(currentSerial, manifest.Serial, Updated: true, fullTargetDir, warnings);
		}
		catch {
			TryDeleteDirectory(stagingDir);
			throw;
		}
	}

	private static void SwapAtomically(string stagingDir, string targetDir) {
		var prevDir = targetDir + ".prev";
		if (Directory.Exists(targetDir)) {
			if (Directory.Exists(prevDir)) {
				Directory.Delete(prevDir, recursive: true);
			}

			Directory.Move(targetDir, prevDir);
		}

		Directory.Move(stagingDir, targetDir);
	}

	private static void TryDeleteDirectory(string path) {
		if (!Directory.Exists(path)) {
			return;
		}

		try {
			Directory.Delete(path, recursive: true);
		}
		catch (IOException) {
			// Best-effort staging cleanup; do not mask original exception.
		}
		catch (UnauthorizedAccessException) {
			// Best-effort staging cleanup; do not mask original exception.
		}
	}

	private static Uri EnsureTrailingSlash(Uri uri) =>
		uri.AbsoluteUri.EndsWith('/') ? uri : new Uri(uri.AbsoluteUri + "/");
}