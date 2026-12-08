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
	private const string PolicyKeyName = "CADistrustedCertificates";
	private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

	private static readonly (string Id, string Name, string RegSubKey)[] WindowsBrowsers = [
		("chrome", "Google Chrome (Forced Windows Policy)", @"SOFTWARE\Policies\Google\Chrome"),
		("edge", "Microsoft Edge (Forced Windows Policy)", @"SOFTWARE\Policies\Microsoft\Edge"),
		("brave", "Brave Browser (Forced Windows Policy)", @"SOFTWARE\Policies\BraveSoftware\Brave"),
		("vivaldi", "Vivaldi (Forced Windows Policy)", @"SOFTWARE\Policies\Vivaldi")
	];

	private static readonly (string Id, string Name, string BundleId)[] MacOsBrowsers = [
		("chrome", "Google Chrome (Forced macOS Managed Preferences)", "com.google.Chrome"),
		("edge", "Microsoft Edge (Forced macOS Managed Preferences)", "com.microsoft.Edge"),
		("brave", "Brave Browser (Forced macOS Managed Preferences)", "com.brave.Browser"),
		("vivaldi", "Vivaldi (Forced macOS Managed Preferences)", "com.vivaldi.Vivaldi")
	];

	private static readonly (string Id, string Name, string[] RelPathParts, string[][] InstallMarkers)[] LinuxBrowsers = [
		("chrome", "Google Chrome (Managed Policy)", ["etc", "opt", "chrome", "policies", "managed"], [["opt", "google", "chrome"], ["etc", "opt", "chrome"]]),
		("chromium", "Chromium (Managed Policy)", ["etc", "chromium", "policies", "managed"], [["etc", "chromium"], ["usr", "bin", "chromium"], ["usr", "bin", "chromium-browser"]]),
		("edge", "Microsoft Edge (Managed Policy)", ["etc", "opt", "edge", "policies", "managed"], [["opt", "microsoft", "msedge"], ["etc", "opt", "edge"]]),
		("brave", "Brave (Managed Policy)", ["etc", "brave", "policies", "managed"], [["opt", "brave.com", "brave"], ["etc", "brave"]]),
		("vivaldi", "Vivaldi (Managed Policy)", ["etc", "vivaldi", "policies", "managed"], [["opt", "vivaldi"], ["etc", "vivaldi"]])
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
		if (effectiveScope == TargetScope.User) {
			return [];
		}

		if (string.Equals(_platform, "linux", StringComparison.OrdinalIgnoreCase)) {
			var detected = new List<TargetInstance>();
			foreach (var (id, name, relParts, markers) in LinuxBrowsers) {
				var dir = CombineRoot(relParts);
				var parent = Path.GetDirectoryName(dir);
				var present = Directory.Exists(dir)
					|| (!string.IsNullOrEmpty(parent) && Directory.Exists(parent))
					|| markers.Any(m => {
						var markerPath = CombineRoot(m);
						return Directory.Exists(markerPath) || File.Exists(markerPath);
					});
				if (present) {
					detected.Add(new TargetInstance(Id, id, name, TargetScope.System, Path.Combine(dir, ManagedPolicyFileName)));
				}
			}

			return detected;
		}

		if (string.Equals(_platform, "windows", StringComparison.OrdinalIgnoreCase)) {
			if (!IsForceBrowserPolicy) {
				return [new TargetInstance(Id, "os-inherited-windows", "Chromium Browsers (OS-Inherited Chrome Root Store)", TargetScope.System)];
			}

			var instances = new List<TargetInstance>(WindowsBrowsers.Length);
			foreach (var (id, name, subKey) in WindowsBrowsers) {
				instances.Add(new TargetInstance(Id, id, name, TargetScope.System, subKey));
			}

			return instances;
		}

		if (string.Equals(_platform, "macos", StringComparison.OrdinalIgnoreCase)) {
			if (!IsForceBrowserPolicy) {
				return [new TargetInstance(Id, "os-inherited-macos", "Chromium Browsers (OS-Inherited Chrome Root Store)", TargetScope.System)];
			}

			var instances = new List<TargetInstance>(MacOsBrowsers.Length);
			foreach (var (id, name, bundleId) in MacOsBrowsers) {
				instances.Add(new TargetInstance(Id, id, name, TargetScope.System, CombineRoot("Library", "Managed Preferences", bundleId + ".plist")));
			}

			return instances;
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

		var toAddEntries = new List<LoadedCertEntry>(plan.ToAddSha256.Count);
		foreach (var sha in plan.ToAddSha256) {
			if (entriesBySha256.TryGetValue(sha, out var entry) && entry.Metadata.Category != CertCategory.CodeSigning) {
				toAddEntries.Add(entry);
			}
		}

		if (string.Equals(_platform, "linux", StringComparison.OrdinalIgnoreCase)) {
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

			var jsonPath = ResolveLinuxPolicyPath(plan.Instance)
				?? throw new AdapterOperationException("Missing Linux Chromium policy path.");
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

		if (string.Equals(_platform, "windows", StringComparison.OrdinalIgnoreCase)) {
			if (windowsPolicyStore is null) {
				throw new AdapterOperationException("Windows Chromium policy store is unavailable.");
			}

			var subKey = ResolveWindowsRegistrySubKey(plan.Instance)
				?? throw new AdapterOperationException($"Unknown Windows Chromium instance '{plan.Instance.InstanceId}'.");
			var existing = windowsPolicyStore.ReadDistrustedBase64Der(subKey);
			var merged = MergeBase64DerList(existing, toAddEntries, plan.ToRemoveSha256);
			windowsPolicyStore.WriteDistrustedBase64Der(subKey, merged);
			return new ApplyResult(plan.Instance, true, plan.ToAddSha256, plan.ToRemoveSha256, []);
		}

		if (string.Equals(_platform, "macos", StringComparison.OrdinalIgnoreCase)) {
			var plistPath = ResolveMacOsPlistPath(plan.Instance)
				?? throw new AdapterOperationException($"Unknown macOS Chromium instance '{plan.Instance.InstanceId}'.");
			if (File.Exists(plistPath)) {
				_ = baselineBackup.CaptureFirstTouchIfAbsent(baselineDir, Id, plistPath, isUserScope: false);
			}

			var existingXml = macOsTrustEngine.ReadPlistAsXml(plistPath);
			var existingList = MacOsTrustEngine.ReadManagedPlistStringArray(existingXml, PolicyKeyName);
			var mergedList = MergeBase64DerList(existingList, toAddEntries, plan.ToRemoveSha256);
			var mergedXml = MacOsTrustEngine.MergeManagedPlist(existingXml, PolicyKeyName, mergedList);

			var dir = Path.GetDirectoryName(plistPath);
			if (!string.IsNullOrEmpty(dir)) {
				Directory.CreateDirectory(dir);
			}

			var tmpPath = plistPath + ".tmp." + Guid.NewGuid().ToString("N");
			File.WriteAllText(tmpPath, mergedXml, Utf8NoBom);
			File.Move(tmpPath, plistPath, overwrite: true);
			baselineBackup.RecordPostApplyFileHash(baselineDir, plistPath, isUserScope: false);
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
		if (!rawBaseline && owned.OwnedSha256.Count == 0) {
			return;
		}

		if (string.Equals(_platform, "linux", StringComparison.OrdinalIgnoreCase)) {
			var jsonPath = ResolveLinuxPolicyPath(instance);
			if (!string.IsNullOrWhiteSpace(jsonPath) && File.Exists(jsonPath)) {
				File.Delete(jsonPath);
			}

			return;
		}

		if (string.Equals(_platform, "windows", StringComparison.OrdinalIgnoreCase) && windowsPolicyStore is not null) {
			var subKey = ResolveWindowsRegistrySubKey(instance);
			if (subKey is null) {
				return;
			}

			var existing = windowsPolicyStore.ReadDistrustedBase64Der(subKey);
			var remaining = FilterOutOwnedSha256(existing, owned.OwnedSha256);
			if (remaining.Count > 0) {
				windowsPolicyStore.WriteDistrustedBase64Der(subKey, remaining);
			}
			else {
				windowsPolicyStore.ClearDistrustedPolicy(subKey);
			}

			return;
		}

		if (string.Equals(_platform, "macos", StringComparison.OrdinalIgnoreCase)) {
			var plistPath = ResolveMacOsPlistPath(instance);
			if (plistPath is null) {
				return;
			}

			if (rawBaseline) {
				var manifest = BaselineBackupManager.LoadManifest(baselineDir);
				if (manifest.Files.TryGetValue(Path.GetFullPath(plistPath), out var rec)) {
					baselineBackup.RestoreRawBaselineFile(rec, baselineDir, force, isUserScope: false);
				}

				return;
			}

			if (!File.Exists(plistPath)) {
				return;
			}

			var existingXml = macOsTrustEngine.ReadPlistAsXml(plistPath);
			if (string.IsNullOrWhiteSpace(existingXml)) {
				return;
			}

			var existingList = MacOsTrustEngine.ReadManagedPlistStringArray(existingXml, PolicyKeyName);
			var remaining = FilterOutOwnedSha256(existingList, owned.OwnedSha256);
			var updatedXml = MacOsTrustEngine.RemoveManagedPlistKeyOrUpdate(existingXml, PolicyKeyName, remaining);
			if (updatedXml is null) {
				File.Delete(plistPath);
			}
			else {
				var tmpPath = plistPath + ".tmp." + Guid.NewGuid().ToString("N");
				File.WriteAllText(tmpPath, updatedXml, Utf8NoBom);
				File.Move(tmpPath, plistPath, overwrite: true);
				baselineBackup.RecordPostApplyFileHash(baselineDir, plistPath, isUserScope: false);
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
			var jsonPath = ResolveLinuxPolicyPath(instance);
			if (string.IsNullOrWhiteSpace(jsonPath) || !File.Exists(jsonPath)) {
				return result;
			}

			try {
				using var doc = JsonDocument.Parse(File.ReadAllText(jsonPath, Encoding.UTF8));
				if (doc.RootElement.TryGetProperty(PolicyKeyName, out var arr) && arr.ValueKind == JsonValueKind.Array) {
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
			var subKey = ResolveWindowsRegistrySubKey(instance);
			if (subKey is not null) {
				foreach (var b64 in windowsPolicyStore.ReadDistrustedBase64Der(subKey)) {
					AddBase64DerSha256(b64, result);
				}
			}

			return result;
		}

		if (string.Equals(_platform, "macos", StringComparison.OrdinalIgnoreCase)) {
			var plistPath = ResolveMacOsPlistPath(instance);
			if (plistPath is not null && File.Exists(plistPath)) {
				try {
					var xml = macOsTrustEngine.ReadPlistAsXml(plistPath);
					foreach (var b64 in MacOsTrustEngine.ReadManagedPlistStringArray(xml, PolicyKeyName)) {
						AddBase64DerSha256(b64, result);
					}
				}
				catch (AdapterOperationException) {
					// Treat corrupt/unreadable plist as empty for read-only Plan/Verify.
				}
			}
		}

		return result;
	}

	private static List<string> MergeBase64DerList(
		IReadOnlyList<string> existingBase64List,
		List<LoadedCertEntry> toAddEntries,
		IReadOnlyList<string> toRemoveSha256) {
		var removeSet = new HashSet<string>(toRemoveSha256, StringComparer.OrdinalIgnoreCase);
		var seenSha = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		var result = new List<string>(existingBase64List.Count + toAddEntries.Count);

		foreach (var raw in existingBase64List) {
			if (TryComputeBase64DerSha256(raw, out var sha)) {
				if (removeSet.Contains(sha) || !seenSha.Add(sha)) {
					continue;
				}
			}

			result.Add(raw);
		}

		foreach (var entry in toAddEntries.OrderBy(static e => e.Metadata.Sha256, StringComparer.Ordinal)) {
			if (seenSha.Add(entry.Metadata.Sha256)) {
				result.Add(entry.Certificate.Base64Der);
			}
		}

		return result;
	}

	private static List<string> FilterOutOwnedSha256(IReadOnlyList<string> existingBase64List, IReadOnlyList<string> ownedSha256) {
		var ownedSet = new HashSet<string>(ownedSha256, StringComparer.OrdinalIgnoreCase);
		var remaining = new List<string>(existingBase64List.Count);
		foreach (var raw in existingBase64List) {
			if (TryComputeBase64DerSha256(raw, out var sha) && ownedSet.Contains(sha)) {
				continue;
			}

			remaining.Add(raw);
		}

		return remaining;
	}

	private string? ResolveLinuxPolicyPath(TargetInstance instance) {
		if (!string.IsNullOrWhiteSpace(instance.Location)) {
			return instance.Location;
		}

		foreach (var (id, _, relParts, _) in LinuxBrowsers) {
			if (string.Equals(id, instance.InstanceId, StringComparison.OrdinalIgnoreCase)) {
				return Path.Combine(CombineRoot(relParts), ManagedPolicyFileName);
			}
		}

		return null;
	}

	private static string? ResolveWindowsRegistrySubKey(TargetInstance instance) {
		if (!string.IsNullOrWhiteSpace(instance.Location)) {
			return instance.Location;
		}

		foreach (var (id, _, subKey) in WindowsBrowsers) {
			if (string.Equals(id, instance.InstanceId, StringComparison.OrdinalIgnoreCase)) {
				return subKey;
			}
		}

		return null;
	}

	private string? ResolveMacOsPlistPath(TargetInstance instance) {
		if (!string.IsNullOrWhiteSpace(instance.Location)) {
			return instance.Location;
		}

		foreach (var (id, _, bundleId) in MacOsBrowsers) {
			if (string.Equals(id, instance.InstanceId, StringComparison.OrdinalIgnoreCase)) {
				return CombineRoot("Library", "Managed Preferences", bundleId + ".plist");
			}
		}

		return null;
	}

	private static void AddBase64DerSha256(string? base64Der, HashSet<string> target) {
		if (TryComputeBase64DerSha256(base64Der, out var sha)) {
			target.Add(sha);
		}
	}

	private static bool TryComputeBase64DerSha256(string? base64Der, out string sha256) {
		sha256 = string.Empty;
		if (string.IsNullOrWhiteSpace(base64Der)) {
			return false;
		}

		try {
			var der = Convert.FromBase64String(base64Der.Trim());
			sha256 = X509CertificateHelper.ComputeSha256Hex(der);
			return true;
		}
		catch (FormatException) {
			return false;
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
