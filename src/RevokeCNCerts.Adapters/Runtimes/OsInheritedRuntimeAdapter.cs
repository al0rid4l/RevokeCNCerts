using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;

namespace RevokeCNCerts.Adapters.Runtimes;

public sealed class OsInheritedRuntimeAdapter(
	string id,
	string displayName,
	IReadOnlyList<string> executableNames,
	OsTrustInheritanceChecker osTrustChecker,
	IRuntimeExecutableLocator executableLocator,
	string caveatNote,
	bool zigStdlibMode = false,
	string? linuxBundlePathOverride = null) : ITargetAdapter {
	public const string DotNetId = "runtime-dotnet";
	public const string GoId = "runtime-go";
	public const string HaskellId = "runtime-haskell";
	public const string ZigId = "runtime-zig";
	public const string RustNativeId = "runtime-rust-native";
	public const string CppNativeId = "runtime-cpp-native";

	public string Id => id;
	public TargetCategory Category => TargetCategory.Runtime;
	public string DisplayName => displayName;
	public IReadOnlyList<string> SupportedPlatforms => ["all"];
	public TargetScope SupportedScope => TargetScope.System;
	public TargetMode Mode => TargetMode.VerifyOnly;
	public TrustStoreModel TrustStoreModel => zigStdlibMode ? TrustStoreModel.PositiveTrustOnly : TrustStoreModel.ExplicitDistrust;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) {
		if (effectiveScope == TargetScope.User) {
			return [];
		}

		var exe = executableLocator.FindExecutable([.. executableNames]);
		if (exe is null) {
			return [];
		}

		return [new TargetInstance(Id, Id + "-system", DisplayName, TargetScope.System, exe)];
	}

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		if (IsZigUnsupportedPlatform()) {
			return new TargetPlan(
				instance,
				[],
				[],
				[],
				[.. tlsDesired.Select(static x => x.Metadata.Sha256)],
				Notes: BuildZigUnsupportedReason());
		}

		var cov = EvaluateCoverage(tlsDesired);
		var blocked = new HashSet<string>(cov.CoveredSha256, StringComparer.OrdinalIgnoreCase);
		var unsupportedSet = new HashSet<string>(cov.UnsupportedSha256, StringComparer.OrdinalIgnoreCase);
		var applicable = tlsDesired.Where(e => !unsupportedSet.Contains(e.Metadata.Sha256)).ToList();
		var unsupported = tlsDesired.Where(e => unsupportedSet.Contains(e.Metadata.Sha256)).ToList();

		return TrustStoreFilter.ComputeDelta(blocked, applicable, unsupported, owned, instance, caveatNote);
	}

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) =>
		new(plan.Instance, true, [], [], [], Notes: $"VerifyOnly: {caveatNote}");

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		if (IsZigUnsupportedPlatform()) {
			return new VerifyResult(
				instance,
				VerifyStatus.Unsupported,
				[],
				[],
				[.. tlsDesired.Select(static x => x.Metadata.Sha256)],
				Reason: BuildZigUnsupportedReason());
		}

		var cov = EvaluateCoverage(tlsDesired);
		if (cov.MissingSha256.Count > 0) {
			return new VerifyResult(
				instance,
				VerifyStatus.Drifted,
				cov.CoveredSha256,
				cov.MissingSha256,
				cov.UnsupportedSha256,
				Reason: $"Inherits OS trust store, which is missing {cov.MissingSha256.Count} revoked cert(s). {caveatNote}");
		}

		if (cov.UnsupportedSha256.Count > 0) {
			return new VerifyResult(
				instance,
				VerifyStatus.PartiallyProtected,
				cov.CoveredSha256,
				[],
				cov.UnsupportedSha256,
				Reason: $"Inherits PositiveTrustOnly OS bundle ({cov.UnsupportedSha256.Count} non-root TLS entries uncovered). {caveatNote}");
		}

		return new VerifyResult(
			instance,
			VerifyStatus.Inherited,
			cov.CoveredSha256,
			[],
			[],
			Reason: $"Protected via OS trust store inheritance. {caveatNote}");
	}

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		// VerifyOnly adapter; restored via OS adapter.
	}

	public static IReadOnlyList<OsInheritedRuntimeAdapter> CreateStandardSet(
		OsTrustInheritanceChecker osTrustChecker,
		IRuntimeExecutableLocator executableLocator) =>
		[
			new(
				DotNetId,
				".NET Runtime (SChannel / SecureTransport / OpenSSL)",
				["dotnet"],
				osTrustChecker,
				executableLocator,
				"Inherits OS trust store; custom HttpClientHandler.ServerCertificateCustomValidationCallback overrides are unaffected."),
			new(
				GoId,
				"Go Runtime (crypto/x509 OS Trust Store)",
				["go"],
				osTrustChecker,
				executableLocator,
				"Inherits OS trust store via crypto/x509; binaries embedding custom tls.Config.RootCAs pools are unaffected."),
			new(
				HaskellId,
				"Haskell Runtime (GHC / system-x509 / OpenSSL)",
				["ghc", "cabal", "stack"],
				osTrustChecker,
				executableLocator,
				"Inherits OS / OpenSSL trust store for system-x509; statically embedded CA stores are unaffected."),
			new(
				ZigId,
				"Zig Stdlib TLS (std.crypto.Certificate.Bundle)",
				["zig"],
				osTrustChecker,
				executableLocator,
				"Linux Zig std.crypto.Certificate.Bundle.rescanLinux reads the system PEM bundle (PositiveTrustOnly).",
				zigStdlibMode: true),
			new(
				RustNativeId,
				"Rust (Dynamic native-tls / rustls-platform-verifier)",
				["rustc", "cargo"],
				osTrustChecker,
				executableLocator,
				"Applies only to Rust binaries using native-tls or rustls-platform-verifier; statically compiled webpki-roots binaries are NOT covered."),
			new(
				CppNativeId,
				"C / C++ (Dynamic SChannel / SecureTransport / Linux OpenSSL)",
				["openssl", "gcc", "clang", "cl"],
				osTrustChecker,
				executableLocator,
				"Applies to SChannel (Windows), SecureTransport (macOS), and system OpenSSL (Linux). Note: standalone OpenSSL builds on Windows/macOS do not inherit OS Disallowed/deny unless SSL_CERT_FILE is set; statically linked binaries with embedded roots are NOT covered.")
		];

	private bool IsZigUnsupportedPlatform() =>
		zigStdlibMode
		&& (string.Equals(osTrustChecker.Platform, "windows", StringComparison.OrdinalIgnoreCase)
			|| string.Equals(osTrustChecker.Platform, "macos", StringComparison.OrdinalIgnoreCase));

	private string BuildZigUnsupportedReason() =>
		string.Equals(osTrustChecker.Platform, "windows", StringComparison.OrdinalIgnoreCase)
			? "Zig std.crypto.Certificate.Bundle.rescanWindows enumerates Windows ROOT only and ignores the Disallowed store; revoked roots still in Windows ROOT remain trusted by Zig stdlib TLS."
			: "Zig std.crypto.Certificate.Bundle.rescanMac parses raw macOS keychain files directly and ignores Admin Trust Settings (deny); revoked roots in SystemRootCertificates.keychain remain trusted by Zig stdlib TLS.";

	private OsTrustCoverage EvaluateCoverage(List<LoadedCertEntry> tlsDesired) =>
		zigStdlibMode
			? OsTrustInheritanceChecker.EvaluateLinuxSystemPemBundle(tlsDesired, linuxBundlePathOverride)
			: osTrustChecker.EvaluateTlsCoverage(tlsDesired);
}
