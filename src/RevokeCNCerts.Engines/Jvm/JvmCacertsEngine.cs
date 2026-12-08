using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Process;

namespace RevokeCNCerts.Engines.Jvm;

public sealed record JvmTrustedCert(string Alias, string Sha256, byte[] RawDer);

public sealed record JvmApplyOutcome(
	IReadOnlyList<string> RemovedSha256,
	IReadOnlyList<string> RestoredSha256,
	IReadOnlyList<ArchivedCert> NewlyArchived);

public sealed class JvmCacertsEngine(
	IProcessRunner process,
	IFileOwnershipRestorer ownershipRestorer) {
	public const string DefaultStorePassword = "changeit";

	public static string? FindSiblingKeytool(string cacertsPath) {
		var exeName = OperatingSystem.IsWindows() ? "keytool.exe" : "keytool";
		var full = Path.GetFullPath(cacertsPath);
		var securityDir = Path.GetDirectoryName(full);
		var libDir = securityDir is null ? null : Path.GetDirectoryName(securityDir);
		var homeOrJreDir = libDir is null ? null : Path.GetDirectoryName(libDir);
		if (homeOrJreDir is null) {
			return null;
		}

		var directBin = Path.Combine(homeOrJreDir, "bin", exeName);
		if (File.Exists(directBin)) {
			return directBin;
		}

		var parentHome = Path.GetDirectoryName(homeOrJreDir);
		if (parentHome is not null) {
			var parentBin = Path.Combine(parentHome, "bin", exeName);
			if (File.Exists(parentBin)) {
				return parentBin;
			}
		}

		return null;
	}

	public IReadOnlyList<JvmTrustedCert> ListTrustedCerts(string cacertsPath, string storePassword = DefaultStorePassword) {
		if (!File.Exists(cacertsPath)) {
			throw new AdapterOperationException($"JVM cacerts file not found at '{cacertsPath}'.");
		}

		if (JksKeyStore.IsJksFile(cacertsPath)) {
			var jks = JksKeyStore.Load(cacertsPath, storePassword);
			var list = new List<JvmTrustedCert>(jks.TrustedCerts.Count);
			foreach (var tc in jks.TrustedCerts) {
				list.Add(new JvmTrustedCert(tc.Alias, X509CertificateHelper.ComputeSha256Hex(tc.RawDer), tc.RawDer));
			}

			return list;
		}

		var keytool = FindSiblingKeytool(cacertsPath);
		if (keytool is not null) {
			var res = process.Run(
				keytool,
				["-J-Duser.language=en", "-J-Duser.country=US", "-list", "-rfc", "-keystore", cacertsPath, "-storepass", storePassword]);
			if (res.ExitCode == 0) {
				return ParseKeytoolListRfc(res.StdOut);
			}
		}

		return LoadViaPkcs12Fallback(cacertsPath, storePassword);
	}

	public JvmApplyOutcome ApplyChanges(
		string cacertsPath,
		IReadOnlySet<string> removeSha256,
		IReadOnlyList<ArchivedCert> restoreCerts,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		string adapterId,
		bool isUserScope,
		string storePassword = DefaultStorePassword) {
		var current = ListTrustedCerts(cacertsPath, storePassword);
		var currentBySha = new HashSet<string>(current.Select(static c => c.Sha256), StringComparer.OrdinalIgnoreCase);

		var toDelete = current.Where(c => removeSha256.Contains(c.Sha256)).ToList();
		var toImport = restoreCerts.Where(a => !currentBySha.Contains(a.Sha256)).ToList();

		if (toDelete.Count == 0 && toImport.Count == 0) {
			return new JvmApplyOutcome([], [], []);
		}

		_ = baselineBackup.CaptureFirstTouchIfAbsent(baselineDir, adapterId, cacertsPath, isUserScope);

		var newlyArchived = new List<ArchivedCert>(toDelete.Count);
		var removedShas = new List<string>(toDelete.Count);
		foreach (var cert in toDelete) {
			newlyArchived.Add(new ArchivedCert(cert.Alias, cert.Sha256, Convert.ToBase64String(cert.RawDer)));
			removedShas.Add(cert.Sha256);
		}

		var restoredShas = new List<string>(toImport.Count);
		foreach (var arch in toImport) {
			restoredShas.Add(arch.Sha256);
		}

		try {
			if (JksKeyStore.IsJksFile(cacertsPath)) {
				ApplyToJksAtomically(cacertsPath, toDelete, toImport, storePassword);
			}
			else {
				ApplyViaKeytoolStaged(cacertsPath, toDelete, toImport, storePassword);
			}

			baselineBackup.RecordPostApplyFileHash(baselineDir, cacertsPath, isUserScope);
			return new JvmApplyOutcome(
				[.. removedShas.Distinct(StringComparer.OrdinalIgnoreCase)],
				[.. restoredShas.Distinct(StringComparer.OrdinalIgnoreCase)],
				newlyArchived);
		}
		finally {
			if (isUserScope) {
				ownershipRestorer.RestoreUserOwnershipIfSudo(cacertsPath);
			}
		}
	}

	public void Restore(
		string cacertsPath,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force,
		bool isUserScope,
		string storePassword = DefaultStorePassword) {
		if (rawBaseline) {
			var manifest = BaselineBackupManager.LoadManifest(baselineDir);
			var full = Path.GetFullPath(cacertsPath);
			if (manifest.Files.TryGetValue(full, out var rec)) {
				baselineBackup.RestoreRawBaselineFile(rec, baselineDir, force, isUserScope);
			}

			return;
		}

		if (owned.ArchivedCerts.Count == 0 || !File.Exists(cacertsPath)) {
			return;
		}

		_ = ApplyChanges(
			cacertsPath,
			new HashSet<string>(StringComparer.OrdinalIgnoreCase),
			owned.ArchivedCerts,
			baselineBackup,
			baselineDir,
			owned.AdapterId,
			isUserScope,
			storePassword);
	}

	private static void ApplyToJksAtomically(
		string cacertsPath,
		List<JvmTrustedCert> toDelete,
		List<ArchivedCert> toImport,
		string storePassword) {
		var jks = JksKeyStore.Load(cacertsPath, storePassword);
		var deleteAliases = new HashSet<string>(toDelete.Select(static c => c.Alias), StringComparer.OrdinalIgnoreCase);
		jks.TrustedCerts.RemoveAll(c => deleteAliases.Contains(c.Alias));

		var existingAliases = new HashSet<string>(jks.TrustedCerts.Select(static c => c.Alias), StringComparer.OrdinalIgnoreCase);
		var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
		foreach (var arch in toImport) {
			var rawDer = Convert.FromBase64String(arch.Base64Der);
			var alias = string.IsNullOrWhiteSpace(arch.Alias) ? "revokecncerts-" + arch.Sha256[..12] : arch.Alias;
			if (existingAliases.Add(alias)) {
				jks.TrustedCerts.Add(new JksTrustedCertEntry(alias, nowMs, "X.509", rawDer));
			}
		}

		var tmpPath = cacertsPath + ".tmp." + Guid.NewGuid().ToString("N");
		try {
			File.WriteAllBytes(tmpPath, jks.Serialize(storePassword));
			File.Move(tmpPath, cacertsPath, overwrite: true);
		}
		finally {
			if (File.Exists(tmpPath)) {
				File.Delete(tmpPath);
			}
		}
	}

	private void ApplyViaKeytoolStaged(
		string cacertsPath,
		List<JvmTrustedCert> toDelete,
		List<ArchivedCert> toImport,
		string storePassword) {
		var keytool = FindSiblingKeytool(cacertsPath)
			?? throw new AdapterOperationException($"Cannot modify non-JKS cacerts '{cacertsPath}': sibling keytool executable not found.");

		var stagedPath = cacertsPath + ".stage." + Guid.NewGuid().ToString("N");
		File.Copy(cacertsPath, stagedPath, overwrite: true);

		try {
			foreach (var cert in toDelete) {
				var res = process.Run(
					keytool,
					["-J-Duser.language=en", "-J-Duser.country=US", "-delete", "-alias", cert.Alias, "-keystore", stagedPath, "-storepass", storePassword]);
				if (res.ExitCode != 0) {
					throw new AdapterOperationException(
						$"keytool -delete alias '{cert.Alias}' failed (exit {res.ExitCode}): {res.StdErr.Trim()} {res.StdOut.Trim()}".Trim());
				}
			}

			foreach (var arch in toImport) {
				var rawDer = Convert.FromBase64String(arch.Base64Der);
				var alias = string.IsNullOrWhiteSpace(arch.Alias) ? "revokecncerts-" + arch.Sha256[..12] : arch.Alias;
				var tmpCer = Path.Combine(Path.GetTempPath(), "revokecncerts_jvm_" + Guid.NewGuid().ToString("N") + ".cer");
				try {
					File.WriteAllBytes(tmpCer, rawDer);
					var res = process.Run(
						keytool,
						["-J-Duser.language=en", "-J-Duser.country=US", "-importcert", "-noprompt", "-trustcacerts", "-alias", alias, "-file", tmpCer, "-keystore", stagedPath, "-storepass", storePassword]);
					if (res.ExitCode != 0) {
						throw new AdapterOperationException(
							$"keytool -importcert alias '{alias}' failed (exit {res.ExitCode}): {res.StdErr.Trim()} {res.StdOut.Trim()}".Trim());
					}
				}
				finally {
					if (File.Exists(tmpCer)) {
						File.Delete(tmpCer);
					}
				}
			}

			File.Move(stagedPath, cacertsPath, overwrite: true);
		}
		finally {
			if (File.Exists(stagedPath)) {
				File.Delete(stagedPath);
			}
		}
	}

	internal static IReadOnlyList<JvmTrustedCert> ParseKeytoolListRfc(string output) {
		var results = new List<JvmTrustedCert>();
		string? currentAlias = null;
		var inPem = false;
		var pemLines = new List<string>();

		using var reader = new StringReader(output);
		string? line;
		while ((line = reader.ReadLine()) is not null) {
			var trimmed = line.Trim();
			if (trimmed.StartsWith("Alias name:", StringComparison.OrdinalIgnoreCase)) {
				currentAlias = trimmed["Alias name:".Length..].Trim();
				inPem = false;
				pemLines.Clear();
				continue;
			}

			if (string.Equals(trimmed, "-----BEGIN CERTIFICATE-----", StringComparison.Ordinal)) {
				inPem = true;
				pemLines.Clear();
				pemLines.Add(trimmed);
				continue;
			}

			if (inPem) {
				pemLines.Add(trimmed);
				if (string.Equals(trimmed, "-----END CERTIFICATE-----", StringComparison.Ordinal)) {
					inPem = false;
					var pem = string.Join('\n', pemLines);
					var parsed = X509CertificateHelper.LoadPemBundle(pem);
					if (parsed.Count > 0) {
						var alias = string.IsNullOrWhiteSpace(currentAlias) ? parsed[0].Sha256[..12] : currentAlias;
						results.Add(new JvmTrustedCert(alias, parsed[0].Sha256, parsed[0].RawDer));
					}

					currentAlias = null;
					pemLines.Clear();
				}
			}
		}

		return results;
	}

	private static List<JvmTrustedCert> LoadViaPkcs12Fallback(string cacertsPath, string storePassword) {
		try {
			var certs = X509CertificateLoader.LoadPkcs12CollectionFromFile(cacertsPath, storePassword);
			var results = new List<JvmTrustedCert>(certs.Count);
			foreach (var cert in certs) {
				try {
					var raw = cert.RawData;
					var sha = X509CertificateHelper.ComputeSha256Hex(raw);
					var alias = string.IsNullOrWhiteSpace(cert.FriendlyName) ? sha[..12] : cert.FriendlyName;
					results.Add(new JvmTrustedCert(alias, sha, raw));
				}
				finally {
					cert.Dispose();
				}
			}

			return results;
		}
		catch (CryptographicException ex) {
			throw new AdapterOperationException($"Failed to read JVM cacerts '{cacertsPath}': {ex.Message}");
		}
	}
}
