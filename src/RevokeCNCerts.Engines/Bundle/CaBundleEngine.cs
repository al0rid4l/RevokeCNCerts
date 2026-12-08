using System.Security.Cryptography;
using System.Text;

using Cysharp.Text;

using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Storage;

namespace RevokeCNCerts.Engines.Bundle;

public sealed record CaBundleBuildResult(
	int BaseCount,
	int RemovedCount,
	int OutputCount,
	string OutputPath);

public sealed record CaBundleInspection(
	bool IsValid,
	int CertCount,
	IReadOnlyList<string> PresentRevokedSha256,
	string? Error = null);

public sealed class CaBundleEngine(IFileOwnershipRestorer ownershipRestorer) {
	private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

	public CaBundleBuildResult BuildFilteredBundle(
		string baseRootsPemPath,
		IReadOnlySet<string> revokedSha256,
		string outputPath,
		bool isUserScope) {
		var baseText = File.ReadAllText(baseRootsPemPath, Encoding.UTF8);
		var baseCerts = X509CertificateHelper.LoadPemBundle(baseText);

		var removed = 0;
		var kept = 0;
		using var sb = ZString.CreateStringBuilder();
		foreach (var cert in baseCerts) {
			if (revokedSha256.Contains(cert.Sha256)) {
				removed++;
				continue;
			}

			sb.Append("# ");
			sb.Append(cert.Subject);
			sb.Append('\n');
			sb.Append(X509CertificateHelper.ExportPem(cert.RawDer));
			kept++;
		}

		var dir = Path.GetDirectoryName(outputPath);
		if (!string.IsNullOrEmpty(dir)) {
			FileOwnershipHelper.EnsureUserDirectoryOwned(dir, ownershipRestorer, isUserScope);
		}

		var tmpPath = outputPath + ".tmp." + Guid.NewGuid().ToString("N");
		File.WriteAllText(tmpPath, sb.ToString(), Utf8NoBom);
		if (!isUserScope && !OperatingSystem.IsWindows()) {
			File.SetUnixFileMode(tmpPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
		}

		File.Move(tmpPath, outputPath, overwrite: true);

		if (isUserScope) {
			ownershipRestorer.RestoreUserOwnershipIfSudo(outputPath);
		}

		return new CaBundleBuildResult(baseCerts.Count, removed, kept, outputPath);
	}

	public static CaBundleInspection InspectBundle(
		string bundlePath,
		IReadOnlySet<string> revokedSha256) {
		if (!File.Exists(bundlePath)) {
			return new CaBundleInspection(false, 0, [], $"CA bundle '{bundlePath}' does not exist.");
		}

		try {
			var text = File.ReadAllText(bundlePath, Encoding.UTF8);
			var certs = X509CertificateHelper.LoadPemBundle(text);
			if (certs.Count == 0) {
				return new CaBundleInspection(false, 0, [], $"CA bundle '{bundlePath}' contains 0 certificates.");
			}

			var present = new List<string>();
			var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
			foreach (var cert in certs) {
				if (revokedSha256.Contains(cert.Sha256) && seen.Add(cert.Sha256)) {
					present.Add(cert.Sha256);
				}
			}

			return new CaBundleInspection(true, certs.Count, present);
		}
		catch (CryptographicException ex) {
			return new CaBundleInspection(false, 0, [], $"Corrupt certificate in CA bundle '{bundlePath}': {ex.Message}");
		}
		catch (ArgumentException ex) {
			return new CaBundleInspection(false, 0, [], $"Malformed PEM in CA bundle '{bundlePath}': {ex.Message}");
		}
		catch (IOException ex) {
			return new CaBundleInspection(false, 0, [], $"Failed to read CA bundle '{bundlePath}': {ex.Message}");
		}
		catch (UnauthorizedAccessException ex) {
			return new CaBundleInspection(false, 0, [], $"Access denied reading CA bundle '{bundlePath}': {ex.Message}");
		}
	}

	public static IReadOnlyList<string> FindPresentRevokedRoots(
		string bundlePath,
		IReadOnlySet<string> revokedSha256) {
		var inspection = InspectBundle(bundlePath, revokedSha256);
		return inspection.IsValid ? inspection.PresentRevokedSha256 : [];
	}
}
