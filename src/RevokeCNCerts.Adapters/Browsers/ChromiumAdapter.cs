using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Darwin;
using RevokeCNCerts.Engines.Declarative;
using RevokeCNCerts.Engines.Windows;

namespace RevokeCNCerts.Adapters.Browsers;

public sealed class BrowserPolicyRuntimeOptions {
	public bool ForceBrowserPolicy;
}

public sealed class ChromiumAdapter(
	WindowsStoreEngine? windowsStoreEngine,
	IWindowsChromiumPolicyStore? windowsPolicyStore,
	MacOsTrustEngine macOsTrustEngine,
	string? platformOverride = null,
	bool forceBrowserPolicy = false,
	string rootPrefixOverride = "/",
	BrowserPolicyRuntimeOptions? runtimeOptions = null) : ITargetAdapter {
	public const string AdapterId = "browser-chromium";
	private const string ManagedPolicyFileName = "revokecncerts.json";
	private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

	private static readonly (string Id, string Name, string RegSubKey)[] WindowsBrowsers = [
		("chrome", "Google Chrome", @"SOFTWARE\Policies\Google\Chrome"),
		("edge", "Microsoft Edge", @"SOFTWARE\Policies\Microsoft\Edge"),
		("brave", "Brave Browser", @"SOFTWARE\Policies\BraveSoftware\Brave"),
		("vivaldi", "Vivaldi", @"SOFTWARE\Policies\Vivaldi")
	];

	private static readonly (string Id, string Name, string BundleId)[] MacOsBrowsers = [
		("chrome", "Google Chrome", "com.google.Chrome"),
		("edge", "Microsoft Edge", "com.microsoft.Edge"),
		("brave", "Brave Browser", "com.brave.Browser"),
		("vivaldi", "Vivaldi", "com.vivaldi.Vivaldi")
	];

	private static readonly (string Id, string Name, string[] RelPathParts)[] LinuxBrowsers = [
		("chrome", "Google Chrome (Managed Policy)", ["etc", "opt", "chrome", "policies", "managed"]),
		("chromium", "Chromium (Managed Policy)", ["etc", "chromium", "policies", "managed"]),
		("edge", "Microsoft Edge (Managed Policy)", ["etc", "opt", "edge", "policies", "managed"]),
		("brave", "Brave (Managed Policy)", ["etc", "brave", "policies", "managed"]),
		("vivaldi", "Vivaldi (Managed Policy)", ["etc", "vivaldi", "policies", "managed"])
	];

	private readonly string _platform = platformOverride ?? PathLayout.GetCurrentPlatformKey();

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.Browser;
	public string DisplayName => "Chromium-Family Browsers (Chrome / Edge / Brave / Vivaldi)";
	public IReadOnlyList<string> SupportedPlatforms => ["all"];
	public TargetScope SupportedScope => TargetScope.System;
	public TrustStoreModel TrustStoreModel => TrustStoreModel.ExplicitDistrust;

	private bool IsForceBrowserPolicy => runtimeOptions?.ForceBrowserPolicy ?? forceBrowserPolicy;

	public TargetMode Mode =>
		string.Equals(_platform, "linux", StringComparison.OrdinalIgnoreCase) || IsForceBrowserPolicy
			? TargetMode.Mutating
			: TargetMode.VerifyOnly;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) {
		if (string.Equals(_platform, "linux", StringComparison.OrdinalIgnoreCase)) {
			if (effectiveScope == TargetScope.User) {
				return [];
			}

			var detected = new List<TargetInstance>();
			foreach (var (id, name, relParts) in LinuxBrowsers) {
				var dir = CombineRoot(relParts);
				var parent = Path.GetDirectoryName(dir);
				if (Directory.Exists(dir) || (!string.IsNullOrEmpty(parent) && Directory.Exists(parent))) {
					detected.Add(new TargetInstance(Id, id, name, TargetScope.System, Path.Combine(dir, ManagedPolicyFileName)));
				}
			}

			return detected;
		}

		if (string.Equals(_platform, "windows", StringComparison.OrdinalIgnoreCase)) {
			if (!IsForceBrowserPolicy) {
				return [new TargetInstance(Id, "os-inherited-windows", "Chromium Browsers (OS-Inherited Chrome Root Store)", TargetScope.System)];
			}

			return effectiveScope == TargetScope.User
				? []
				: [new TargetInstance(Id, WindowsBrowsers[0].Id, "Chromium Browsers (Forced Windows Enterprise Policy)", TargetScope.System, WindowsBrowsers[0].RegSubKey)];
		}

		if (string.Equals(_platform, "macos", StringComparison.OrdinalIgnoreCase)) {
			if (!IsForceBrowserPolicy) {
				return [new TargetInstance(Id, "os-inherited-macos", "Chromium Browsers (OS-Inherited Chrome Root Store)", TargetScope.System)];
			}

			return effectiveScope == TargetScope.User
				? []
				: [new TargetInstance(Id, MacOsBrowsers[0].Id, "Chromium Browsers (Forced macOS Managed Preferences)", TargetScope.System, CombineRoot("Library", "Managed Preferences", MacOsBrowsers[0].BundleId + ".plist"))];
		}

		return [];
	}

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
		var tlsDesired = FilterTlsEntries(desired);
		if (Mode == TargetMode.VerifyOnly) {
			var osBlocked = ReadOsInheritedBlockedSha256(tlsDesired);
			return TrustStoreFilter.ComputeDelta(
				osBlocked,
				tlsDesired,
				[],
				owned,
				instance,
				notes: "Personal unmanaged machine: Chrome Root Store inherits OS distrust store (pass --force-browser-policy on managed endpoints).");
		}

		var currentlyBlocked = ReadManagedPolicyBlockedSha256(instance);
		return TrustStoreFilter.ComputeDelta(currentlyBlocked, tlsDesired, [], owned, instance);
	}

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) {
		if (Mode == TargetMode.VerifyOnly) {
			return new ApplyResult(plan.Instance, true, [], [], [], Notes: "VerifyOnly (OS-inherited): no browser policy written.");
		}

		var desiredSet = new HashSet<string>(plan.AlreadySatisfiedSha256, StringComparer.OrdinalIgnoreCase);
		foreach (var sha in plan.ToAddSha256) {
			desiredSet.Add(sha);
		}

		foreach (var sha in plan.ToRemoveSha256) {
			desiredSet.Remove(sha);
		}

		var targetEntries = entriesBySha256.Values
			.Where(e => e.Metadata.Category != CertCategory.CodeSigning && desiredSet.Contains(e.Metadata.Sha256))
			.OrderBy(static e => e.Metadata.Sha256, StringComparer.Ordinal)
			.ToList();

		if (string.Equals(_platform, "linux", StringComparison.OrdinalIgnoreCase)) {
			var jsonPath = plan.Instance.Location ?? throw new AdapterOperationException("Missing Linux Chromium policy path.");
			var dir = Path.GetDirectoryName(jsonPath);
			if (!string.IsNullOrEmpty(dir)) {
				Directory.CreateDirectory(dir);
			}

			var json = DeclarativeGeneratorEngine.GenerateLinuxChromiumPolicyJson(targetEntries);
			var tmpPath = jsonPath + ".tmp." + Guid.NewGuid().ToString("N");
			File.WriteAllText(tmpPath, json, Utf8NoBom);
			File.Move(tmpPath, jsonPath, overwrite: true);
			return new ApplyResult(plan.Instance, true, plan.ToAddSha256, plan.ToRemoveSha256, []);
		}

		var base64List = targetEntries.Select(static e => e.Certificate.Base64Der).ToList();
		if (string.Equals(_platform, "windows", StringComparison.OrdinalIgnoreCase)) {
			if (windowsPolicyStore is null) {
				throw new AdapterOperationException("Windows Chromium policy store is unavailable.");
			}

			foreach (var (_, _, subKey) in WindowsBrowsers) {
				windowsPolicyStore.WriteDistrustedBase64Der(subKey, base64List);
			}

			return new ApplyResult(plan.Instance, true, plan.ToAddSha256, plan.ToRemoveSha256, []);
		}

		if (string.Equals(_platform, "macos", StringComparison.OrdinalIgnoreCase)) {
			var plistPath = plan.Instance.Location ?? CombineRoot("Library", "Managed Preferences", MacOsBrowsers[0].BundleId + ".plist");
			if (File.Exists(plistPath)) {
				_ = baselineBackup.CaptureFirstTouchIfAbsent(baselineDir, Id, plistPath, isUserScope: false);
			}

			var existingXml = File.Exists(plistPath) ? File.ReadAllText(plistPath, Encoding.UTF8) : null;
			var merged = MacOsTrustEngine.MergeManagedPlist(existingXml, "CADistrustedCertificates", base64List);
			var dir = Path.GetDirectoryName(plistPath);
			if (!string.IsNullOrEmpty(dir)) {
				Directory.CreateDirectory(dir);
			}

			var tmpPath = plistPath + ".tmp." + Guid.NewGuid().ToString("N");
			File.WriteAllText(tmpPath, merged, Utf8NoBom);
			File.Move(tmpPath, plistPath, overwrite: true);
			if (File.Exists(plistPath)) {
				baselineBackup.RecordPostApplyFileHash(baselineDir, plistPath, isUserScope: false);
			}

			return new ApplyResult(plan.Instance, true, plan.ToAddSha256, plan.ToRemoveSha256, []);
		}

		return new ApplyResult(plan.Instance, false, [], [], [], ErrorMessage: $"Unsupported platform '{_platform}'.");
	}

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var tlsDesired = FilterTlsEntries(desired);
		var blocked = Mode == TargetMode.VerifyOnly
			? ReadOsInheritedBlockedSha256(tlsDesired)
			: ReadManagedPolicyBlockedSha256(instance);

		var covered = new List<string>();
		var missing = new List<string>();
		foreach (var item in tlsDesired) {
			if (blocked.Contains(item.Metadata.Sha256)) {
				covered.Add(item.Metadata.Sha256);
			}
			else {
				missing.Add(item.Metadata.Sha256);
			}
		}

		var status = missing.Count > 0
			? VerifyStatus.Drifted
			: (Mode == TargetMode.VerifyOnly ? VerifyStatus.Inherited : VerifyStatus.Protected);
		var reason = status == VerifyStatus.Inherited
			? "Protected via Chrome Root Store inheritance of OS distrust store (zero enterprise policy banner)."
			: null;

		return new VerifyResult(instance, status, covered, missing, [], reason);
	}

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		if (string.Equals(_platform, "linux", StringComparison.OrdinalIgnoreCase)) {
			if (!string.IsNullOrWhiteSpace(instance.Location) && File.Exists(instance.Location)) {
				File.Delete(instance.Location);
			}

			return;
		}

		if (string.Equals(_platform, "windows", StringComparison.OrdinalIgnoreCase) && windowsPolicyStore is not null) {
			foreach (var (_, _, subKey) in WindowsBrowsers) {
				windowsPolicyStore.ClearDistrustedPolicy(subKey);
			}

			return;
		}

		if (string.Equals(_platform, "macos", StringComparison.OrdinalIgnoreCase)) {
			var plistPath = instance.Location ?? CombineRoot("Library", "Managed Preferences", MacOsBrowsers[0].BundleId + ".plist");
			if (rawBaseline) {
				var manifest = BaselineBackupManager.LoadManifest(baselineDir);
				if (manifest.Files.TryGetValue(Path.GetFullPath(plistPath), out var rec)) {
					baselineBackup.RestoreRawBaselineFile(rec, baselineDir, force, isUserScope: false);
				}

				return;
			}

			if (File.Exists(plistPath)) {
				var existingXml = File.ReadAllText(plistPath, Encoding.UTF8);
				var cleared = MacOsTrustEngine.MergeManagedPlist(existingXml, "CADistrustedCertificates", []);
				var tmpPath = plistPath + ".tmp." + Guid.NewGuid().ToString("N");
				File.WriteAllText(tmpPath, cleared, Utf8NoBom);
				File.Move(tmpPath, plistPath, overwrite: true);
			}
		}
	}

	private HashSet<string> ReadOsInheritedBlockedSha256(IReadOnlyList<LoadedCertEntry> tlsDesired) {
		var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		if (string.Equals(_platform, "windows", StringComparison.OrdinalIgnoreCase) && windowsStoreEngine is not null) {
			foreach (var sha in windowsStoreEngine.ListDisallowed(StoreLocation.LocalMachine)) {
				result.Add(sha);
			}

			foreach (var sha in windowsStoreEngine.ListDisallowed(StoreLocation.CurrentUser)) {
				result.Add(sha);
			}

			return result;
		}

		if (string.Equals(_platform, "macos", StringComparison.OrdinalIgnoreCase)) {
			var denied = macOsTrustEngine.ListDeniedCertHashes();
			foreach (var item in tlsDesired) {
				if (denied.Contains(item.Metadata.Sha1) || denied.Contains(item.Metadata.Sha256)) {
					result.Add(item.Metadata.Sha256);
				}
			}
		}

		return result;
	}

	private HashSet<string> ReadManagedPolicyBlockedSha256(TargetInstance instance) {
		var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

		if (string.Equals(_platform, "linux", StringComparison.OrdinalIgnoreCase)) {
			if (string.IsNullOrWhiteSpace(instance.Location) || !File.Exists(instance.Location)) {
				return result;
			}

			try {
				using var doc = JsonDocument.Parse(File.ReadAllText(instance.Location, Encoding.UTF8));
				if (doc.RootElement.TryGetProperty("CADistrustedCertificates", out var arr) && arr.ValueKind == JsonValueKind.Array) {
					foreach (var el in arr.EnumerateArray()) {
						AddBase64DerSha256(el.GetString(), result);
					}
				}
			}
			catch (JsonException) {
				// Treat malformed JSON as empty.
			}

			return result;
		}

		if (string.Equals(_platform, "windows", StringComparison.OrdinalIgnoreCase) && windowsPolicyStore is not null) {
			var subKey = instance.Location ?? WindowsBrowsers[0].RegSubKey;
			foreach (var b64 in windowsPolicyStore.ReadDistrustedBase64Der(subKey)) {
				AddBase64DerSha256(b64, result);
			}

			return result;
		}

		return result;
	}

	private static void AddBase64DerSha256(string? base64Der, HashSet<string> target) {
		if (string.IsNullOrWhiteSpace(base64Der)) {
			return;
		}

		try {
			var der = Convert.FromBase64String(base64Der.Trim());
			target.Add(X509CertificateHelper.ComputeSha256Hex(der));
		}
		catch (FormatException) {
			// Skip malformed Base64 strings.
		}
	}

	private string CombineRoot(params string[] parts) {
		var current = rootPrefixOverride;
		foreach (var part in parts) {
			current = Path.Combine(current, part);
		}

		return current;
	}

	private static List<LoadedCertEntry> FilterTlsEntries(IReadOnlyList<LoadedCertEntry> desired) =>
		[.. desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning)];
}