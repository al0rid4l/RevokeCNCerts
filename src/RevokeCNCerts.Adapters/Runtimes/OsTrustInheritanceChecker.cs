using System.Security.Cryptography.X509Certificates;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Engines.Darwin;
using RevokeCNCerts.Engines.Linux;
using RevokeCNCerts.Engines.Windows;

namespace RevokeCNCerts.Adapters.Runtimes;

public sealed record OsTrustCoverage(
	TrustStoreModel EffectiveModel,
	IReadOnlyList<string> CoveredSha256,
	IReadOnlyList<string> MissingSha256,
	IReadOnlyList<string> UnsupportedSha256);

public sealed class OsTrustInheritanceChecker(
	WindowsStoreEngine? windowsStoreEngine,
	MacOsTrustEngine macOsTrustEngine,
	LinuxPkiEngine linuxPkiEngine,
	string? platformOverride = null,
	string? linuxBundlePathOverride = null) {
	private readonly string _platform = platformOverride ?? PathLayout.GetCurrentPlatformKey();
	private readonly LinuxPkiEngine _linuxPkiEngine = linuxPkiEngine;

	public string Platform => _platform;

	public OsTrustCoverage EvaluateTlsCoverage(IReadOnlyList<LoadedCertEntry> desired) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();

		if (string.Equals(_platform, "windows", StringComparison.OrdinalIgnoreCase)) {
			var blocked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
			if (windowsStoreEngine is not null) {
				foreach (var sha in windowsStoreEngine.ListDisallowed(StoreLocation.LocalMachine)) {
					blocked.Add(sha);
				}

				foreach (var sha in windowsStoreEngine.ListDisallowed(StoreLocation.CurrentUser)) {
					blocked.Add(sha);
				}
			}

			return SplitCoverage(TrustStoreModel.ExplicitDistrust, tlsDesired, blocked, []);
		}

		if (string.Equals(_platform, "macos", StringComparison.OrdinalIgnoreCase)) {
			var denied = macOsTrustEngine.ListDeniedCertHashes();
			var blocked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
			foreach (var item in tlsDesired) {
				if (denied.Contains(item.Metadata.Sha1) || denied.Contains(item.Metadata.Sha256)) {
					blocked.Add(item.Metadata.Sha256);
				}
			}

			return SplitCoverage(TrustStoreModel.ExplicitDistrust, tlsDesired, blocked, []);
		}

		// On Linux (including p11-kit distros like Arch/Fedora/RHEL/openSUSE), language runtimes (.NET/Go/Rust/Deno/Haskell/OpenSSL)
		// read the extracted flat PEM bundle rather than loading p11-kit-trust.so via PKCS#11.
		// Inspect the actual extracted PEM bundle as PositiveTrustOnly so uncovered intermediate/cross-signed CAs are NEVER misreported as Protected/Inherited!
		_ = _linuxPkiEngine;
		return EvaluateLinuxSystemPemBundle(tlsDesired, linuxBundlePathOverride);
	}

	public static OsTrustCoverage EvaluateLinuxSystemPemBundle(IReadOnlyList<LoadedCertEntry> tlsDesired, string? bundlePathOverride = null) {
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel.PositiveTrustOnly, tlsDesired);
		var bundlePath = bundlePathOverride ?? FindFirstExistingLinuxCaBundle();
		if (bundlePath is null) {
			return new OsTrustCoverage(
				TrustStoreModel.PositiveTrustOnly,
				[],
				[.. applicable.Select(static x => x.Metadata.Sha256)],
				[.. unsupported.Select(static x => x.Metadata.Sha256)]);
		}

		var desiredSet = new HashSet<string>(applicable.Select(static x => x.Metadata.Sha256), StringComparer.OrdinalIgnoreCase);
		var inspection = CaBundleEngine.InspectBundle(bundlePath, desiredSet);
		if (!inspection.IsValid) {
			return new OsTrustCoverage(
				TrustStoreModel.PositiveTrustOnly,
				[],
				[.. applicable.Select(static x => x.Metadata.Sha256)],
				[.. unsupported.Select(static x => x.Metadata.Sha256)]);
		}

		var stillPresent = new HashSet<string>(inspection.PresentRevokedSha256, StringComparer.OrdinalIgnoreCase);
		var covered = new List<string>();
		var missing = new List<string>();
		foreach (var item in applicable) {
			if (stillPresent.Contains(item.Metadata.Sha256)) {
				missing.Add(item.Metadata.Sha256);
			}
			else {
				covered.Add(item.Metadata.Sha256);
			}
		}

		return new OsTrustCoverage(
			TrustStoreModel.PositiveTrustOnly,
			covered,
			missing,
			[.. unsupported.Select(static x => x.Metadata.Sha256)]);
	}

	public static string? FindFirstExistingLinuxCaBundle() {
		string[] candidates = [
			"/etc/ssl/certs/ca-certificates.crt",
			"/etc/ssl/certs/ca-bundle.crt",
			"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
			"/etc/pki/tls/certs/ca-bundle.crt",
			"/etc/ssl/ca-bundle.pem"
		];

		foreach (var path in candidates) {
			if (File.Exists(path)) {
				return path;
			}
		}

		return null;
	}

	private static OsTrustCoverage SplitCoverage(
		TrustStoreModel model,
		IReadOnlyList<LoadedCertEntry> applicable,
		HashSet<string> blocked,
		IReadOnlyList<LoadedCertEntry> unsupported) {
		var covered = new List<string>();
		var missing = new List<string>();
		foreach (var item in applicable) {
			if (blocked.Contains(item.Metadata.Sha256)) {
				covered.Add(item.Metadata.Sha256);
			}
			else {
				missing.Add(item.Metadata.Sha256);
			}
		}

		return new OsTrustCoverage(model, covered, missing, [.. unsupported.Select(static x => x.Metadata.Sha256)]);
	}
}
