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
			Directory.CreateDirectory(dir);
			if (isUserScope) {
				ownershipRestorer.RestoreUserOwnershipIfSudo(dir);
			}
		}

		var tmpPath = outputPath + ".tmp." + Guid.NewGuid().ToString("N");
		File.WriteAllText(tmpPath, sb.ToString(), Utf8NoBom);
		File.Move(tmpPath, outputPath, overwrite: true);

		if (isUserScope) {
			ownershipRestorer.RestoreUserOwnershipIfSudo(outputPath);
		}

		return new CaBundleBuildResult(baseCerts.Count, removed, kept, outputPath);
	}

	public static IReadOnlyList<string> FindPresentRevokedRoots(
		string bundlePath,
		IReadOnlySet<string> revokedSha256) {
		if (!File.Exists(bundlePath)) {
			return [];
		}

		var text = File.ReadAllText(bundlePath, Encoding.UTF8);
		var certs = X509CertificateHelper.LoadPemBundle(text);
		var present = new List<string>();
		var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

		foreach (var cert in certs) {
			if (revokedSha256.Contains(cert.Sha256) && seen.Add(cert.Sha256)) {
				present.Add(cert.Sha256);
			}
		}

		return present;
	}
}