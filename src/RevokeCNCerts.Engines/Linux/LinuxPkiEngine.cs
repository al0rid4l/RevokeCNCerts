using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using Cysharp.Text;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Process;

namespace RevokeCNCerts.Engines.Linux;

public enum LinuxDistroTrustKind {
	P11KitArch,
	P11KitRedHat,
	P11KitOpenSuse,
	DebianCaCertificates,
	Unknown
}

public sealed class LinuxPkiEngine(
	IProcessRunner process,
	IFileOwnershipRestorer ownershipRestorer,
	string rootPrefix = "/") {
	private const string ManagedFilePrefix = "revokecncerts-";
	private const string ManagedFileSuffix = ".p11-kit";
	private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

	public string RootPrefix => rootPrefix;

	public bool IsNixOs() => File.Exists(CombineRoot("etc", "NIXOS"));

	public LinuxDistroTrustKind DetectDistroTrustKind() {
		if (Directory.Exists(CombineRoot("etc", "ca-certificates", "trust-source"))) {
			return LinuxDistroTrustKind.P11KitArch;
		}

		if (Directory.Exists(CombineRoot("etc", "pki", "ca-trust", "source"))) {
			return LinuxDistroTrustKind.P11KitRedHat;
		}

		if (Directory.Exists(CombineRoot("etc", "pki", "trust", "blacklist"))
			|| Directory.Exists(CombineRoot("etc", "pki", "trust"))) {
			return LinuxDistroTrustKind.P11KitOpenSuse;
		}

		if (File.Exists(CombineRoot("etc", "ca-certificates.conf"))) {
			return LinuxDistroTrustKind.DebianCaCertificates;
		}

		return LinuxDistroTrustKind.Unknown;
	}

	public string GetP11KitBlacklistDirectory(LinuxDistroTrustKind kind) =>
		kind switch {
			LinuxDistroTrustKind.P11KitArch => CombineRoot("etc", "ca-certificates", "trust-source", "blacklist"),
			LinuxDistroTrustKind.P11KitRedHat => CombineRoot("etc", "pki", "ca-trust", "source", "blacklist"),
			LinuxDistroTrustKind.P11KitOpenSuse => CombineRoot("etc", "pki", "trust", "blacklist"),
			_ => throw new AdapterOperationException($"Distro kind '{kind}' does not use p11-kit blacklist.")
		};

	public string? FindExtractedCaBundlePath(LinuxDistroTrustKind kind) {
		string[] candidates = kind switch {
			LinuxDistroTrustKind.DebianCaCertificates => [
				CombineRoot("etc", "ssl", "certs", "ca-certificates.crt")
			],
			LinuxDistroTrustKind.P11KitArch => [
				CombineRoot("etc", "ca-certificates", "extracted", "tls-ca-bundle.pem"),
				CombineRoot("etc", "ssl", "certs", "ca-certificates.crt")
			],
			LinuxDistroTrustKind.P11KitRedHat => [
				CombineRoot("etc", "pki", "ca-trust", "extracted", "pem", "tls-ca-bundle.pem"),
				CombineRoot("etc", "pki", "tls", "certs", "ca-bundle.crt")
			],
			LinuxDistroTrustKind.P11KitOpenSuse => [
				CombineRoot("var", "lib", "ca-certificates", "ca-bundle.pem"),
				CombineRoot("etc", "ssl", "ca-bundle.pem")
			],
			_ => []
		};

		foreach (var candidate in candidates) {
			if (File.Exists(candidate)) {
				return candidate;
			}
		}

		return null;
	}

	public IReadOnlySet<string> ListP11KitBlockedSha256(LinuxDistroTrustKind kind) {
		var dir = GetP11KitBlacklistDirectory(kind);
		var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		if (!Directory.Exists(dir)) {
			return result;
		}

		foreach (var file in Directory.EnumerateFiles(dir)) {
			try {
				var text = File.ReadAllText(file, Encoding.UTF8);
				if (string.IsNullOrWhiteSpace(text)) {
					continue;
				}

				var name = Path.GetFileName(file);
				if (name.StartsWith(ManagedFilePrefix, StringComparison.Ordinal)
					&& name.EndsWith(ManagedFileSuffix, StringComparison.Ordinal)) {
					if (!text.Contains("x-distrusted: true", StringComparison.Ordinal)) {
						continue;
					}

					var expectedSha = name[ManagedFilePrefix.Length..^ManagedFileSuffix.Length];
					foreach (var cert in X509CertificateHelper.LoadPemBundle(text)) {
						if (string.Equals(cert.Sha256, expectedSha, StringComparison.OrdinalIgnoreCase)) {
							result.Add(cert.Sha256);
						}
					}

					continue;
				}

				foreach (var cert in X509CertificateHelper.LoadPemBundle(text)) {
					result.Add(cert.Sha256);
				}
			}
			catch (IOException) {
				// Ignore unreadable files.
			}
			catch (CryptographicException) {
				// Ignore non-PEM files.
			}
		}

		return result;
	}

	public void WriteP11KitDistrust(LoadedCertEntry entry, LinuxDistroTrustKind? kindOverride = null) {
		var kind = kindOverride ?? DetectDistroTrustKind();
		var dir = GetP11KitBlacklistDirectory(kind);
		Directory.CreateDirectory(dir);

		var path = Path.Combine(dir, ManagedFilePrefix + entry.Metadata.Sha256 + ManagedFileSuffix);
		var content = FormatP11KitObject(entry);
		var tmpPath = path + ".tmp." + Guid.NewGuid().ToString("N");
		File.WriteAllText(tmpPath, content, Utf8NoBom);
		File.Move(tmpPath, path, overwrite: true);
	}

	public bool RemoveP11KitDistrust(LinuxDistroTrustKind kind, string sha256) {
		var dir = GetP11KitBlacklistDirectory(kind);
		var path = Path.Combine(dir, ManagedFilePrefix + sha256 + ManagedFileSuffix);
		if (!File.Exists(path)) {
			return false;
		}

		File.Delete(path);
		return true;
	}

	public IReadOnlySet<string> ListDebianActiveTrustedRootSha256() {
		var confPath = CombineRoot("etc", "ca-certificates.conf");
		var shareRoot = CombineRoot("usr", "share", "ca-certificates");
		var active = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

		if (!File.Exists(confPath)) {
			return active;
		}

		foreach (var rawLine in File.ReadLines(confPath, Encoding.UTF8)) {
			var trimmed = rawLine.Trim();
			if (trimmed.Length == 0 || trimmed.StartsWith('#') || trimmed.StartsWith('!')) {
				continue;
			}

			var certPath = Path.Combine(shareRoot, trimmed.Replace('/', Path.DirectorySeparatorChar));
			if (!File.Exists(certPath)) {
				continue;
			}

			try {
				foreach (var cert in X509CertificateHelper.LoadPemBundle(File.ReadAllText(certPath, Encoding.UTF8))) {
					active.Add(cert.Sha256);
				}
			}
			catch (IOException) {
				// Ignore unreadable cert files.
			}
			catch (CryptographicException) {
				// Ignore unparseable cert files.
			}
		}

		return active;
	}

	public IReadOnlyList<string> ApplyDebianExclusions(
		IReadOnlyList<string> toExcludeSha256,
		IReadOnlyList<string> toReEnableSha256,
		BaselineBackupManager baselineBackup,
		string baselineDir) =>
		ApplyDebianExclusionsDetailed(toExcludeSha256, toReEnableSha256, baselineBackup, baselineDir).Added;

	public (IReadOnlyList<string> Added, IReadOnlyList<string> Removed) ApplyDebianExclusionsDetailed(
		IReadOnlyList<string> toExcludeSha256,
		IReadOnlyList<string> toReEnableSha256,
		BaselineBackupManager baselineBackup,
		string baselineDir) {
		var confPath = CombineRoot("etc", "ca-certificates.conf");
		var shareRoot = CombineRoot("usr", "share", "ca-certificates");
		if (!File.Exists(confPath)) {
			throw new AdapterOperationException($"Debian ca-certificates configuration not found at '{confPath}'.");
		}

		var excludeSet = new HashSet<string>(toExcludeSha256, StringComparer.OrdinalIgnoreCase);
		var reEnableSet = new HashSet<string>(toReEnableSha256, StringComparer.OrdinalIgnoreCase);
		var newlyExcluded = new List<string>();
		var actuallyReEnabled = new List<string>();
		var lines = File.ReadAllLines(confPath, Encoding.UTF8);
		var changed = false;

		for (var i = 0; i < lines.Length; i++) {
			var line = lines[i];
			var trimmed = line.Trim();
			if (trimmed.Length == 0 || trimmed.StartsWith('#')) {
				continue;
			}

			var isExcluded = trimmed.StartsWith('!');
			var relPath = isExcluded ? trimmed[1..].TrimStart() : trimmed;
			var certPath = Path.Combine(shareRoot, relPath.Replace('/', Path.DirectorySeparatorChar));
			if (!File.Exists(certPath)) {
				continue;
			}

			var shas = TryReadCertSha256Set(certPath);
			if (!isExcluded && shas.Any(s => excludeSet.Contains(s))) {
				lines[i] = "!" + relPath;
				changed = true;
				foreach (var sha in shas.Where(s => excludeSet.Contains(s))) {
					newlyExcluded.Add(sha);
				}
			}
			else if (isExcluded && shas.Any(s => reEnableSet.Contains(s))) {
				lines[i] = relPath;
				changed = true;
				foreach (var sha in shas.Where(s => reEnableSet.Contains(s))) {
					actuallyReEnabled.Add(sha);
				}
			}
		}

		if (changed) {
			_ = baselineBackup.CaptureFirstTouchIfAbsent(baselineDir, "os-linux", confPath, isUserScope: false);
			var tmpPath = confPath + ".tmp." + Guid.NewGuid().ToString("N");
			File.WriteAllText(tmpPath, string.Join('\n', lines) + "\n", Utf8NoBom);
			File.Move(tmpPath, confPath, overwrite: true);
			baselineBackup.RecordPostApplyFileHash(baselineDir, confPath, isUserScope: false);
			RefreshTrustStore(LinuxDistroTrustKind.DebianCaCertificates);
		}

		return (newlyExcluded, actuallyReEnabled);
	}

	public void RestoreDebianExclusions(
		IReadOnlyList<string> ownedSha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		var confPath = CombineRoot("etc", "ca-certificates.conf");
		if (rawBaseline) {
			var manifest = BaselineBackupManager.LoadManifest(baselineDir);
			var key = Path.GetFullPath(confPath);
			if (manifest.Files.TryGetValue(key, out var record)) {
				baselineBackup.RestoreRawBaselineFile(record, baselineDir, force, isUserScope: false);
				RefreshTrustStore(LinuxDistroTrustKind.DebianCaCertificates);
			}

			return;
		}

		if (!File.Exists(confPath) || ownedSha256.Count == 0) {
			return;
		}

		var shareRoot = CombineRoot("usr", "share", "ca-certificates");
		var ownedSet = new HashSet<string>(ownedSha256, StringComparer.OrdinalIgnoreCase);
		var lines = File.ReadAllLines(confPath, Encoding.UTF8);
		var changed = false;

		for (var i = 0; i < lines.Length; i++) {
			var trimmed = lines[i].Trim();
			if (!trimmed.StartsWith('!')) {
				continue;
			}

			var relPath = trimmed[1..];
			var certPath = Path.Combine(shareRoot, relPath.Replace('/', Path.DirectorySeparatorChar));
			if (!File.Exists(certPath)) {
				continue;
			}

			var shas = TryReadCertSha256Set(certPath);
			if (shas.Any(s => ownedSet.Contains(s))) {
				lines[i] = relPath;
				changed = true;
			}
		}

		if (changed) {
			var tmpPath = confPath + ".tmp." + Guid.NewGuid().ToString("N");
			File.WriteAllText(tmpPath, string.Join('\n', lines) + "\n", Utf8NoBom);
			File.Move(tmpPath, confPath, overwrite: true);
			RefreshTrustStore(LinuxDistroTrustKind.DebianCaCertificates);
		}
	}

	public void RefreshTrustStore(LinuxDistroTrustKind kind) {
		ProcessResult result = kind switch {
			LinuxDistroTrustKind.P11KitRedHat => process.Run(ResolveExecutable("update-ca-trust", "/usr/bin/update-ca-trust"), ["extract"]),
			LinuxDistroTrustKind.P11KitArch => process.Run(ResolveExecutable("trust", "/usr/bin/trust"), ["extract-compat"]),
			LinuxDistroTrustKind.P11KitOpenSuse => process.Run(ResolveExecutable("update-ca-certificates", "/usr/sbin/update-ca-certificates"), []),
			LinuxDistroTrustKind.DebianCaCertificates => process.Run(ResolveExecutable("update-ca-certificates", "/usr/sbin/update-ca-certificates"), []),
			_ => throw new AdapterOperationException($"Unsupported Linux trust store kind: {kind}.")
		};

		if (result.ExitCode != 0) {
			throw new AdapterOperationException(
				$"Failed to refresh Linux trust store ({kind}, exit {result.ExitCode}): {result.StdErr.Trim()}");
		}
	}

	private string ResolveExecutable(string bareName, string standardAbsolutePath) =>
		string.Equals(rootPrefix, "/", StringComparison.Ordinal) && File.Exists(standardAbsolutePath)
			? standardAbsolutePath
			: bareName;

	public void WriteUserScopedFile(string path, string content) {
		var dir = Path.GetDirectoryName(path);
		if (!string.IsNullOrEmpty(dir)) {
			Directory.CreateDirectory(dir);
			ownershipRestorer.RestoreUserOwnershipIfSudo(dir);
		}

		var tmpPath = path + ".tmp." + Guid.NewGuid().ToString("N");
		File.WriteAllText(tmpPath, content, Utf8NoBom);
		File.Move(tmpPath, path, overwrite: true);
		ownershipRestorer.RestoreUserOwnershipIfSudo(path);
	}

	private string CombineRoot(params string[] parts) {
		var current = rootPrefix;
		foreach (var part in parts) {
			current = Path.Combine(current, part);
		}

		return current;
	}

	private static string FormatP11KitObject(LoadedCertEntry entry) {
		using var cert = X509CertificateLoader.LoadCertificate(entry.Certificate.RawDer);
		var spkiBytes = cert.PublicKey.ExportSubjectPublicKeyInfo();

		using var sb = ZString.CreateStringBuilder();
		sb.Append("[p11-kit-object-v1]\n");
		sb.Append("label: \"");
		sb.Append(entry.Metadata.Name.Replace("\"", "'", StringComparison.Ordinal).Replace('\n', ' ').Replace('\r', ' '));
		sb.Append("\"\n");
		sb.Append("class: certificate\n");
		sb.Append("certificate-type: x-509\n");
		sb.Append("x-distrusted: true\n");
		sb.Append("public-key-info: \"");
		const string hex = "0123456789abcdef";
		foreach (var b in spkiBytes) {
			sb.Append('%');
			sb.Append(hex[b >> 4]);
			sb.Append(hex[b & 0x0F]);
		}

		sb.Append("\"\n");
		sb.Append(X509CertificateHelper.ExportPem(entry.Certificate.RawDer));
		return sb.ToString();
	}

	private static List<string> TryReadCertSha256Set(string certPath) {
		try {
			var certs = X509CertificateHelper.LoadPemBundle(File.ReadAllText(certPath, Encoding.UTF8));
			return [.. certs.Select(static c => c.Sha256)];
		}
		catch (IOException) {
			return [];
		}
		catch (CryptographicException) {
			return [];
		}
	}
}