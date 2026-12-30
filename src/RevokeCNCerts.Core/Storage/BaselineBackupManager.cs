using System.Text;
using System.Text.Json;

using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Serialization;

namespace RevokeCNCerts.Core.Storage;

public sealed class RestoreConflictException : Exception {
	public RestoreConflictException() { }

	public RestoreConflictException(string message) : base(message) { }

	public RestoreConflictException(string message, Exception innerException) : base(message, innerException) { }
}

public sealed class BaselineBackupManager(IFileOwnershipRestorer ownershipRestorer) {
	private const string ManifestFileName = "manifest.json";
	private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

	public BaselineFileRecord CaptureFirstTouchIfAbsent(
		string baselineDir,
		string adapterId,
		string targetPath,
		bool isUserScope = false) {
		var fullTarget = Path.GetFullPath(targetPath);
		var manifest = LoadManifest(baselineDir);

		if (manifest.Files.TryGetValue(fullTarget, out var existing)) {
			return existing;
		}

		FileOwnershipHelper.EnsureUserDirectoryOwned(baselineDir, ownershipRestorer, isUserScope);

		var originalBytes = File.ReadAllBytes(fullTarget);
		var originalSha = X509CertificateHelper.ComputeSha256Hex(originalBytes);
		var keyHash = X509CertificateHelper.ComputeSha256Hex(Encoding.UTF8.GetBytes(fullTarget));
		var backupName = keyHash + ".bak";
		var backupPath = Path.Combine(baselineDir, backupName);

		File.WriteAllBytes(backupPath, originalBytes);
		if (isUserScope) {
			ownershipRestorer.RestoreUserOwnershipIfSudo(backupPath);
		}

		var record = new BaselineFileRecord(
			AdapterId: adapterId,
			TargetPath: fullTarget,
			BackupFileName: backupName,
			OriginalSha256: originalSha,
			PostApplySha256: null,
			CapturedAt: DateTimeOffset.UtcNow);

		var updatedFiles = new Dictionary<string, BaselineFileRecord>(manifest.Files, StringComparer.Ordinal) {
			[fullTarget] = record
		};

		SaveManifest(baselineDir, new BaselineManifest(manifest.SchemaVersion, updatedFiles), isUserScope);
		return record;
	}

	public void RecordPostApplyFileHash(string baselineDir, string targetPath, bool isUserScope = false) {
		var fullTarget = Path.GetFullPath(targetPath);
		var manifest = LoadManifest(baselineDir);
		if (!manifest.Files.TryGetValue(fullTarget, out var existing)) {
			return;
		}

		if (!File.Exists(fullTarget)) {
			return;
		}

		var postSha = X509CertificateHelper.ComputeSha256Hex(File.ReadAllBytes(fullTarget));
		var updatedFiles = new Dictionary<string, BaselineFileRecord>(manifest.Files, StringComparer.Ordinal) {
			[fullTarget] = existing with { PostApplySha256 = postSha }
		};

		SaveManifest(baselineDir, new BaselineManifest(manifest.SchemaVersion, updatedFiles), isUserScope);
	}

	public static BaselineManifest LoadManifest(string baselineDir) {
		var manifestPath = Path.Combine(baselineDir, ManifestFileName);
		if (!File.Exists(manifestPath)) {
			return BaselineManifest.Empty;
		}

		ReadOnlySpan<byte> bytes = File.ReadAllBytes(manifestPath);
		if (bytes.StartsWith("\xEF\xBB\xBF"u8)) {
			bytes = bytes[3..];
		}

		return JsonSerializer.Deserialize(bytes, CoreJsonContext.Default.BaselineManifest) ?? BaselineManifest.Empty;
	}

	public void RestoreRawBaselineFile(
		BaselineFileRecord record,
		string baselineDir,
		bool force,
		bool isUserScope = false) {
		var backupPath = Path.Combine(baselineDir, record.BackupFileName);
		if (!File.Exists(backupPath)) {
			throw new FileNotFoundException($"Baseline backup file missing: {backupPath}", backupPath);
		}

		if (!force && File.Exists(record.TargetPath) && record.PostApplySha256 is not null) {
			var currentSha = X509CertificateHelper.ComputeSha256Hex(File.ReadAllBytes(record.TargetPath));
			if (!string.Equals(currentSha, record.PostApplySha256, StringComparison.OrdinalIgnoreCase)) {
				throw new RestoreConflictException(
					$"Target file '{record.TargetPath}' was modified after apply (expected SHA-256 {record.PostApplySha256}, actual {currentSha}). Pass --force to overwrite.");
			}
		}

		var targetDir = Path.GetDirectoryName(record.TargetPath);
		if (!string.IsNullOrEmpty(targetDir)) {
			Directory.CreateDirectory(targetDir);
		}

		var backupBytes = File.ReadAllBytes(backupPath);
		var tmpPath = record.TargetPath + ".restore.tmp." + Guid.NewGuid().ToString("N");
		File.WriteAllBytes(tmpPath, backupBytes);
		File.Move(tmpPath, record.TargetPath, overwrite: true);

		if (isUserScope) {
			ownershipRestorer.RestoreUserOwnershipIfSudo(record.TargetPath);
		}
	}

	public void MigrateLegacyRecordsIfAbsent(
		string sourceBaselineDir,
		string destinationBaselineDir,
		string adapterId,
		string? instanceLocation,
		bool destinationIsUserScope) {
		if (string.Equals(Path.GetFullPath(sourceBaselineDir), Path.GetFullPath(destinationBaselineDir), StringComparison.OrdinalIgnoreCase)) {
			return;
		}

		var sourceManifest = LoadManifest(sourceBaselineDir);
		if (sourceManifest.Files.Count == 0) {
			return;
		}

		var pathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
		string? fullLocation = null;
		string? locationPrefix = null;
		if (!string.IsNullOrWhiteSpace(instanceLocation)) {
			try {
				fullLocation = Path.GetFullPath(instanceLocation);
				locationPrefix = fullLocation.EndsWith(Path.DirectorySeparatorChar)
					? fullLocation
					: fullLocation + Path.DirectorySeparatorChar;
			}
			catch (ArgumentException) {
				fullLocation = null;
			}
		}

		var matchedKeys = new List<string>();
		foreach (var (key, rec) in sourceManifest.Files) {
			if (!string.Equals(rec.AdapterId, adapterId, StringComparison.Ordinal)) {
				continue;
			}

			if (fullLocation is not null
				&& !string.Equals(rec.TargetPath, fullLocation, pathComparison)
				&& !(locationPrefix is not null && rec.TargetPath.StartsWith(locationPrefix, pathComparison))) {
				continue;
			}

			matchedKeys.Add(key);
		}

		if (matchedKeys.Count == 0) {
			return;
		}

		var destManifest = LoadManifest(destinationBaselineDir);
		var destFiles = new Dictionary<string, BaselineFileRecord>(destManifest.Files, StringComparer.Ordinal);
		var srcFiles = new Dictionary<string, BaselineFileRecord>(sourceManifest.Files, StringComparer.Ordinal);
		var destChanged = false;
		var srcChanged = false;

		foreach (var key in matchedKeys) {
			var rec = sourceManifest.Files[key];
			var srcBak = Path.Combine(sourceBaselineDir, rec.BackupFileName);
			if (!destFiles.ContainsKey(key) && File.Exists(srcBak)) {
				FileOwnershipHelper.EnsureUserDirectoryOwned(destinationBaselineDir, ownershipRestorer, destinationIsUserScope);
				var destBak = Path.Combine(destinationBaselineDir, rec.BackupFileName);
				File.Copy(srcBak, destBak, overwrite: true);
				if (destinationIsUserScope) {
					ownershipRestorer.RestoreUserOwnershipIfSudo(destBak);
				}

				destFiles[key] = rec;
				destChanged = true;
			}

			if (destFiles.ContainsKey(key)) {
				srcFiles.Remove(key);
				srcChanged = true;
			}
		}

		if (destChanged) {
			SaveManifest(destinationBaselineDir, new BaselineManifest(destManifest.SchemaVersion, destFiles), destinationIsUserScope);
		}

		if (srcChanged) {
			SaveManifest(sourceBaselineDir, new BaselineManifest(sourceManifest.SchemaVersion, srcFiles), isUserScope: false);
		}
	}

	private void SaveManifest(string baselineDir, BaselineManifest manifest, bool isUserScope) {
		var manifestPath = Path.Combine(baselineDir, ManifestFileName);
		var json = JsonSerializer.Serialize(manifest, CoreJsonContext.Default.BaselineManifest);
		var tmpPath = manifestPath + ".tmp." + Guid.NewGuid().ToString("N");
		File.WriteAllText(tmpPath, json + "\n", Utf8NoBom);
		File.Move(tmpPath, manifestPath, overwrite: true);

		if (isUserScope) {
			ownershipRestorer.RestoreUserOwnershipIfSudo(manifestPath);
		}
	}
}