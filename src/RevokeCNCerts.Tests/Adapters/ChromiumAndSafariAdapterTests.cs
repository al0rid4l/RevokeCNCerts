using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

using RevokeCNCerts.Adapters.Browsers;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Darwin;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Engines.Windows;
using RevokeCNCerts.Tests.Engines;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Adapters;

public sealed class ChromiumAndSafariAdapterTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_ChrTests_" + Guid.NewGuid().ToString("N"));

	public ChromiumAndSafariAdapterTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void UnmanagedWindowsChromiumDefaultsToVerifyOnlyInheritedWithZeroRegistryWrites() {
		var winStore = new WindowsStoreEngineTests.InMemoryWindowsCertificateStore();
		var winEngine = new WindowsStoreEngine(winStore, DisallowedOnlyCodeSigningPolicyProvider.Instance);
		var policyStore = new InMemoryWindowsChromiumPolicyStore();

		var root = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(root.Certificate));

		var adapter = new ChromiumAdapter(
			winEngine,
			policyStore,
			new MacOsTrustEngine(new FakeProcessRunner()),
			platformOverride: "windows",
			forceBrowserPolicy: false);

		Assert.Equal(TargetMode.VerifyOnly, adapter.Mode);
		var inst = Assert.Single(adapter.Detect(TargetScope.All));

		// Before OS Disallowed has root -> Drifted
		Assert.Equal(VerifyStatus.Drifted, adapter.Verify(inst, [loaded]).Status);

		// Once OS LocalMachine\Disallowed has root -> Inherited (ZERO Registry policy writes!)
		winStore.AddToDisallowed(StoreLocation.LocalMachine, root.RawDer);
		Assert.Equal(VerifyStatus.Inherited, adapter.Verify(inst, [loaded]).Status);
		Assert.Empty(policyStore.WrittenKeys);
	}

	[Fact]
	public void ForcedWindowsChromiumWritesBase64DerRegistryPolicyAndRestoresCleanly() {
		var winStore = new WindowsStoreEngineTests.InMemoryWindowsCertificateStore();
		var winEngine = new WindowsStoreEngine(winStore, DisallowedOnlyCodeSigningPolicyProvider.Instance);
		var policyStore = new InMemoryWindowsChromiumPolicyStore();

		var root = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(root.Certificate));

		var adapter = new ChromiumAdapter(
			winEngine,
			policyStore,
			new MacOsTrustEngine(new FakeProcessRunner()),
			platformOverride: "windows",
			forceBrowserPolicy: true);

		Assert.Equal(TargetMode.Mutating, adapter.Mode);
		var instances = adapter.Detect(TargetScope.System);
		Assert.Equal(4, instances.Count);
		var chromeInst = instances.Single(static i => i.InstanceId == "chrome");
		var edgeInst = instances.Single(static i => i.InstanceId == "edge");

		// Pre-existing IT/enterprise CADistrustedCertificates entry must be preserved across Apply & Restore!
		var corpCert = EphemeralCertFactory.CreateRootCa("CN=Corp PreExisting Distrust, C=US");
		policyStore.WriteDistrustedBase64Der(chromeInst.Location!, [corpCert.Base64Der]);

		var owned = AdapterLedgerEntry.Empty(adapter.Id, chromeInst.InstanceId, TargetScope.System);
		var plan = adapter.Plan(chromeInst, [loaded], owned);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);

		var apply = adapter.Apply(
			plan,
			new Dictionary<string, LoadedCertEntry>(StringComparer.OrdinalIgnoreCase) { [root.Sha256] = loaded },
			backup,
			Path.Combine(_tempRoot, "base"),
			owned);

		Assert.True(apply.Succeeded);
		Assert.Equal(VerifyStatus.Protected, adapter.Verify(chromeInst, [loaded]).Status);
		// Edge was not applied yet -> honestly reports Drifted (never masked by Chrome!)
		Assert.Equal(VerifyStatus.Drifted, adapter.Verify(edgeInst, [loaded]).Status);

		// Pre-existing enterprise entry is still present alongside our entry.
		var writtenChrome = policyStore.ReadDistrustedBase64Der(chromeInst.Location!);
		Assert.Contains(corpCert.Base64Der, writtenChrome);
		Assert.Contains(root.Base64Der, writtenChrome);

		// Restore removes ONLY our owned entry and preserves pre-existing enterprise entry!
		adapter.Restore(chromeInst, new AdapterLedgerEntry(adapter.Id, chromeInst.InstanceId, apply.AddedSha256, [], TargetScope.System), backup, Path.Combine(_tempRoot, "base"), false, false);
		Assert.Equal(VerifyStatus.Drifted, adapter.Verify(chromeInst, [loaded]).Status);
		var afterRestore = policyStore.ReadDistrustedBase64Der(chromeInst.Location!);
		Assert.Equal([corpCert.Base64Der], afterRestore);

		// Empty owned ledger Restore is a no-op (never wipes pre-existing enterprise policy).
		adapter.Restore(chromeInst, AdapterLedgerEntry.Empty(adapter.Id, chromeInst.InstanceId, TargetScope.System), backup, Path.Combine(_tempRoot, "base"), false, false);
		Assert.Equal([corpCert.Base64Der], policyStore.ReadDistrustedBase64Der(chromeInst.Location!));
	}

	[Fact]
	public void ForcedMacOsChromiumMergesVerifiesAndRestoresPlistsNonDestructively() {
		var rootFs = Path.Combine(_tempRoot, "macos-chr");
		var prefsDir = Path.Combine(rootFs, "Library", "Managed Preferences");
		Directory.CreateDirectory(prefsDir);

		var corpCert = EphemeralCertFactory.CreateRootCa("CN=MDM PreExisting Distrust, C=US");
		var root = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(root.Certificate));

		var chromePlist = Path.Combine(prefsDir, "com.google.Chrome.plist");
		File.WriteAllText(
			chromePlist,
			$"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>HomepageLocation</key><string>https://corp.example</string><key>CADistrustedCertificates</key><array><string>{corpCert.Base64Der}</string></array></dict></plist>\n",
			new UTF8Encoding(false));

		var adapter = new ChromiumAdapter(
			null,
			null,
			new MacOsTrustEngine(new FakeProcessRunner()),
			platformOverride: "macos",
			forceBrowserPolicy: true,
			rootPrefixOverride: rootFs);

		var instances = adapter.Detect(TargetScope.System);
		Assert.Equal(4, instances.Count);
		var chromeInst = instances.Single(static i => i.InstanceId == "chrome");
		var edgeInst = instances.Single(static i => i.InstanceId == "edge");

		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var baselineDir = Path.Combine(_tempRoot, "base-mac");
		var bySha = new Dictionary<string, LoadedCertEntry>(StringComparer.OrdinalIgnoreCase) { [root.Sha256] = loaded };

		// Chrome (pre-existing plist with MDM entry)
		var chromeOwned = AdapterLedgerEntry.Empty(adapter.Id, chromeInst.InstanceId, TargetScope.System);
		var chromePlan = adapter.Plan(chromeInst, [loaded], chromeOwned);
		var chromeApply = adapter.Apply(chromePlan, bySha, backup, baselineDir, chromeOwned);
		Assert.True(chromeApply.Succeeded);
		Assert.Equal(VerifyStatus.Protected, adapter.Verify(chromeInst, [loaded]).Status);
		// Second plan is now a no-op (reads back macOS plist accurately!)
		Assert.Empty(adapter.Plan(chromeInst, [loaded], new AdapterLedgerEntry(adapter.Id, chromeInst.InstanceId, chromeApply.AddedSha256, [], TargetScope.System)).ToAddSha256);

		// Edge (brand-new plist created by RevokeCNCerts)
		var edgeOwned = AdapterLedgerEntry.Empty(adapter.Id, edgeInst.InstanceId, TargetScope.System);
		var edgeApply = adapter.Apply(adapter.Plan(edgeInst, [loaded], edgeOwned), bySha, backup, baselineDir, edgeOwned);
		Assert.True(edgeApply.Succeeded);
		Assert.Equal(VerifyStatus.Protected, adapter.Verify(edgeInst, [loaded]).Status);

		// Restore Chrome: keeps HomepageLocation AND corpCert, removes only root!
		adapter.Restore(chromeInst, new AdapterLedgerEntry(adapter.Id, chromeInst.InstanceId, chromeApply.AddedSha256, [], TargetScope.System), backup, baselineDir, false, false);
		Assert.Equal(VerifyStatus.Drifted, adapter.Verify(chromeInst, [loaded]).Status);
		var remainingChromeXml = File.ReadAllText(chromePlist, Encoding.UTF8);
		Assert.Contains("https://corp.example", remainingChromeXml, StringComparison.Ordinal);
		Assert.Contains(corpCert.Base64Der, remainingChromeXml, StringComparison.Ordinal);
		Assert.DoesNotContain(root.Base64Der, remainingChromeXml, StringComparison.Ordinal);

		// Restore Edge: removes newly created empty plist file completely!
		adapter.Restore(edgeInst, new AdapterLedgerEntry(adapter.Id, edgeInst.InstanceId, edgeApply.AddedSha256, [], TargetScope.System), backup, baselineDir, false, false);
		Assert.False(File.Exists(edgeInst.Location!));
	}

	[Fact]
	public void LinuxChromiumDetectsInstalledBrowserWithoutPreExistingPoliciesDirectory() {
		var rootFs = Path.Combine(_tempRoot, "linux-install-marker");
		Directory.CreateDirectory(Path.Combine(rootFs, "opt", "google", "chrome"));

		var adapter = new ChromiumAdapter(
			null,
			null,
			new MacOsTrustEngine(new FakeProcessRunner()),
			platformOverride: "linux",
			rootPrefixOverride: rootFs);

		var inst = Assert.Single(adapter.Detect(TargetScope.System));
		Assert.Equal("chrome", inst.InstanceId);
		Assert.Empty(adapter.Detect(TargetScope.User));
	}

	[Fact]
	public void LinuxChromiumWritesStandaloneManagedJsonAndPreservesSiblingPolicies() {
		var rootFs = Path.Combine(_tempRoot, "linux-chr");
		var managedDir = Path.Combine(rootFs, "etc", "opt", "chrome", "policies", "managed");
		Directory.CreateDirectory(managedDir);
		var existingPolicy = Path.Combine(managedDir, "corp-bookmarks.json");
		File.WriteAllText(existingPolicy, "{\"ManagedBookmarks\": []}\n", new UTF8Encoding(false));

		var root = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(root.Certificate));

		var adapter = new ChromiumAdapter(
			null,
			null,
			new MacOsTrustEngine(new FakeProcessRunner()),
			platformOverride: "linux",
			forceBrowserPolicy: false,
			rootPrefixOverride: rootFs);

		Assert.Equal(TargetMode.Mutating, adapter.Mode);
		var inst = Assert.Single(adapter.Detect(TargetScope.System));
		var owned = AdapterLedgerEntry.Empty(adapter.Id, inst.InstanceId, TargetScope.System);
		var plan = adapter.Plan(inst, [loaded], owned);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);

		var apply = adapter.Apply(
			plan,
			new Dictionary<string, LoadedCertEntry>(StringComparer.OrdinalIgnoreCase) { [root.Sha256] = loaded },
			backup,
			Path.Combine(_tempRoot, "base-l"),
			owned);

		Assert.True(apply.Succeeded);
		var jsonPath = Path.Combine(managedDir, "revokecncerts.json");
		Assert.True(File.Exists(jsonPath));
		using (var doc = JsonDocument.Parse(File.ReadAllText(jsonPath, Encoding.UTF8))) {
			Assert.Equal(root.Base64Der, doc.RootElement.GetProperty("CADistrustedCertificates")[0].GetString());
		}

		Assert.Equal(VerifyStatus.Protected, adapter.Verify(inst, [loaded]).Status);

		adapter.Restore(inst, new AdapterLedgerEntry(adapter.Id, inst.InstanceId, apply.AddedSha256, [], TargetScope.System), backup, Path.Combine(_tempRoot, "base-l"), false, false);
		Assert.False(File.Exists(jsonPath));
		Assert.True(File.Exists(existingPolicy));
	}

	[Fact]
	public void SafariAdapterVerifiesInheritedMacOsTrustSettings() {
		var root = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(root.Certificate));

		var runner = new FakeMacSecurityRunner();
		var adapter = new SafariAdapter(new MacOsTrustEngine(runner));

		Assert.Equal(TargetMode.VerifyOnly, adapter.Mode);
		var inst = Assert.Single(adapter.Detect(TargetScope.All));
		Assert.Equal(VerifyStatus.Drifted, adapter.Verify(inst, [loaded]).Status);

		runner.DeniedSha1.Add(root.Sha1.ToUpperInvariant());
		Assert.Equal(VerifyStatus.Inherited, adapter.Verify(inst, [loaded]).Status);
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed class InMemoryWindowsChromiumPolicyStore : IWindowsChromiumPolicyStore {
		public Dictionary<string, List<string>> WrittenKeys { get; } = new(StringComparer.OrdinalIgnoreCase);

		public IReadOnlyList<string> ReadDistrustedBase64Der(string registrySubKey) =>
			WrittenKeys.TryGetValue(registrySubKey, out var list) ? list : [];

		public void WriteDistrustedBase64Der(string registrySubKey, IReadOnlyList<string> base64DerList) =>
			WrittenKeys[registrySubKey] = [.. base64DerList];

		public void ClearDistrustedPolicy(string registrySubKey) =>
			WrittenKeys.Remove(registrySubKey);
	}

	private sealed class FakeProcessRunner : IProcessRunner {
		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) => new(0, "", "");
	}

	private sealed class FakeMacSecurityRunner : IProcessRunner {
		public HashSet<string> DeniedSha1 { get; } = new(StringComparer.OrdinalIgnoreCase);

		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) {
			if (args.Count >= 3 && string.Equals(args[0], "trust-settings-export", StringComparison.Ordinal)) {
				var entriesXml = string.Concat(DeniedSha1.Select(static h =>
					$"<key>{h}</key><dict><key>trustSettings</key><array><dict><key>kSecTrustSettingsResult</key><integer>3</integer></dict></array></dict>"));
				File.WriteAllText(args[2], $"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>trustList</key><dict>{entriesXml}</dict></dict></plist>");
			}

			return new ProcessResult(0, "", "");
		}
	}
}