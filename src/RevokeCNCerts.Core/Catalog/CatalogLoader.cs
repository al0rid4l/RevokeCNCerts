using System.Security.Cryptography;
using System.Text.Json;

using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Serialization;

namespace RevokeCNCerts.Core.Catalog;

public sealed class CatalogIntegrityException : Exception {
	public CatalogIntegrityException() { }

	public CatalogIntegrityException(string message) : base(message) { }

	public CatalogIntegrityException(string message, Exception innerException) : base(message, innerException) { }
}

public sealed record LoadedCertEntry(
	CertEntry Metadata,
	LoadedCertificate Certificate);

public sealed record LoadedCatalog(
	CatalogIndex Index,
	IReadOnlyList<LoadedCertEntry> Entries,
	string BaseRootsPemPath,
	string CatalogDirectory);

public static class CatalogLoader {
	public static LoadedCatalog LoadAndVerify(string catalogDir) {
		if (!Directory.Exists(catalogDir)) {
			throw new CatalogIntegrityException($"Catalog directory does not exist: {catalogDir}");
		}

		var fullCatalogDir = Path.GetFullPath(catalogDir);
		var checksumsPath = Path.Combine(fullCatalogDir, "checksums.sha256");
		var indexPath = Path.Combine(fullCatalogDir, "index.json");
		var baseRootsPath = Path.Combine(fullCatalogDir, "base-roots.pem");

		if (!File.Exists(checksumsPath) || !File.Exists(indexPath) || !File.Exists(baseRootsPath)) {
			throw new CatalogIntegrityException("Catalog is missing required files (index.json, checksums.sha256, or base-roots.pem).");
		}

		var checksums = ParseChecksums(checksumsPath, fullCatalogDir);
		VerifyFileChecksum(fullCatalogDir, "index.json", checksums);
		VerifyFileChecksum(fullCatalogDir, "base-roots.pem", checksums);

		foreach (var kvp in checksums) {
			VerifyFileChecksum(fullCatalogDir, kvp.Key, checksums);
		}

		CatalogIndex index;
		try {
			var indexBytes = File.ReadAllBytes(indexPath);
			index = JsonSerializer.Deserialize(indexBytes, CoreJsonContext.Default.CatalogIndex)
				?? throw new CatalogIntegrityException("index.json deserialized to null.");
		}
		catch (JsonException ex) {
			throw new CatalogIntegrityException("Failed to parse catalog index.json.", ex);
		}

		var seenSha256 = new HashSet<string>(StringComparer.Ordinal);
		var loadedEntries = new List<LoadedCertEntry>(index.Entries.Count);

		foreach (var entry in index.Entries) {
			var normalizedRelPath = NormalizeAndValidateRelativePath(entry.CertPath, fullCatalogDir, out var fullCertPath);
			VerifyFileChecksum(fullCatalogDir, normalizedRelPath, checksums);

			LoadedCertificate loadedCert;
			try {
				var pemText = File.ReadAllText(fullCertPath);
				loadedCert = X509CertificateHelper.LoadPem(pemText);
			}
			catch (CryptographicException ex) {
				throw new CatalogIntegrityException($"Failed to parse PEM certificate '{entry.CertPath}'.", ex);
			}
			catch (ArgumentException ex) {
				throw new CatalogIntegrityException($"Invalid PEM certificate '{entry.CertPath}'.", ex);
			}

			if (!string.Equals(loadedCert.Sha256, entry.Sha256, StringComparison.Ordinal)) {
				throw new CatalogIntegrityException(
					$"DER SHA-256 mismatch for '{entry.Id}': index={entry.Sha256}, actual={loadedCert.Sha256}.");
			}

			if (!string.IsNullOrEmpty(entry.SpkiSha256)
				&& !string.Equals(loadedCert.SpkiSha256, entry.SpkiSha256, StringComparison.Ordinal)) {
				throw new CatalogIntegrityException(
					$"SPKI SHA-256 mismatch for '{entry.Id}': index={entry.SpkiSha256}, actual={loadedCert.SpkiSha256}.");
			}

			if (loadedCert.IsTaiwanSubject) {
				throw new CatalogIntegrityException(
					$"Rejected Taiwan (C=TW) certificate '{entry.Id}' ({loadedCert.Subject}) in catalog.");
			}

			if (!seenSha256.Add(loadedCert.Sha256)) {
				throw new CatalogIntegrityException($"Duplicate certificate SHA-256 '{loadedCert.Sha256}' in index.json.");
			}

			loadedEntries.Add(new LoadedCertEntry(entry, loadedCert));
		}

		return new LoadedCatalog(index, loadedEntries, baseRootsPath, fullCatalogDir);
	}

	public static LoadedCatalog ResolveHighestValidCatalog(
		string? explicitCatalogDir,
		string? configCatalogDir,
		IReadOnlyList<string> candidateDirs) {
		if (!string.IsNullOrWhiteSpace(explicitCatalogDir)) {
			return LoadAndVerify(explicitCatalogDir);
		}

		if (!string.IsNullOrWhiteSpace(configCatalogDir)) {
			return LoadAndVerify(configCatalogDir);
		}

		LoadedCatalog? best = null;
		foreach (var candidate in candidateDirs) {
			if (string.IsNullOrWhiteSpace(candidate) || !Directory.Exists(candidate)) {
				continue;
			}

			try {
				var loaded = LoadAndVerify(candidate);
				if (best is null || loaded.Index.Serial > best.Index.Serial) {
					best = loaded;
				}
			}
			catch (CatalogIntegrityException) {
				// Skip invalid candidate directories during auto-discovery.
			}
			catch (IOException) {
				// Skip unreadable candidate directories during auto-discovery.
			}
			catch (UnauthorizedAccessException) {
				// Skip inaccessible candidate directories during auto-discovery.
			}
		}

		return best ?? throw new CatalogIntegrityException(
			"No valid certificate catalog found. Specify --catalog <path> or run 'revokecncerts db update'.");
	}

	private static Dictionary<string, string> ParseChecksums(string checksumsPath, string fullCatalogDir) {
		var result = new Dictionary<string, string>(StringComparer.Ordinal);
		foreach (var rawLine in File.ReadLines(checksumsPath)) {
			var line = rawLine.Trim();
			if (line.Length == 0 || line.StartsWith('#')) {
				continue;
			}

			var sepIndex = line.IndexOfAny([' ', '\t']);
			if (sepIndex <= 0) {
				throw new CatalogIntegrityException($"Malformed line in checksums.sha256: '{line}'.");
			}

			var hash = line[..sepIndex];
			var relPathRaw = line[sepIndex..].TrimStart();
			if (hash.Length != 64 || relPathRaw.Length == 0) {
				throw new CatalogIntegrityException($"Invalid checksum entry in checksums.sha256: '{line}'.");
			}

			var normalizedRel = NormalizeAndValidateRelativePath(relPathRaw, fullCatalogDir, out _);
			result[normalizedRel] = hash;
		}

		return result;
	}

	private static void VerifyFileChecksum(
		string fullCatalogDir,
		string normalizedRelPath,
		Dictionary<string, string> checksums) {
		if (!checksums.TryGetValue(normalizedRelPath, out var expectedHash)) {
			throw new CatalogIntegrityException($"File '{normalizedRelPath}' is missing from checksums.sha256.");
		}

		var fullPath = Path.GetFullPath(Path.Combine(fullCatalogDir, normalizedRelPath.Replace('/', Path.DirectorySeparatorChar)));
		if (!File.Exists(fullPath)) {
			throw new CatalogIntegrityException($"Catalog file does not exist: '{normalizedRelPath}'.");
		}

		var actualHash = X509CertificateHelper.ComputeSha256Hex(File.ReadAllBytes(fullPath));
		if (!string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase)) {
			throw new CatalogIntegrityException(
				$"Checksum mismatch for '{normalizedRelPath}': expected={expectedHash}, actual={actualHash}.");
		}
	}

	private static string NormalizeAndValidateRelativePath(string relativePath, string fullCatalogDir, out string fullPath) {
		if (string.IsNullOrWhiteSpace(relativePath)) {
			throw new CatalogIntegrityException("Catalog contains an empty relative path.");
		}

		var normalized = relativePath.Replace('\\', '/');
		if (Path.IsPathRooted(relativePath) || normalized.StartsWith('/')) {
			throw new CatalogIntegrityException($"Catalog path must be relative: '{relativePath}'.");
		}

		foreach (var segment in normalized.Split('/')) {
			if (string.Equals(segment, "..", StringComparison.Ordinal)) {
				throw new CatalogIntegrityException($"Catalog path traversal rejected: '{relativePath}'.");
			}
		}

		var rootWithSep = fullCatalogDir.EndsWith(Path.DirectorySeparatorChar)
			? fullCatalogDir
			: fullCatalogDir + Path.DirectorySeparatorChar;
		fullPath = Path.GetFullPath(Path.Combine(fullCatalogDir, normalized.Replace('/', Path.DirectorySeparatorChar)));

		var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
		if (!fullPath.StartsWith(rootWithSep, comparison)) {
			throw new CatalogIntegrityException($"Catalog path escapes catalog root: '{relativePath}'.");
		}

		return normalized;
	}
}