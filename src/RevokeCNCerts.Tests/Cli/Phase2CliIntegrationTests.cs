using RevokeCNCerts.Adapters;
using RevokeCNCerts.Adapters.Browsers;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Darwin;
using RevokeCNCerts.Engines.Linux;
using RevokeCNCerts.Engines.Nss;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Engines.Windows;
using RevokeCNCerts.Tests.Engines;

using Xunit;

namespace RevokeCNCerts.Tests.Cli;

public sealed class Phase2CliIntegrationTests {
	[Fact]
	public void AdapterRegistryIncludesAllPhase1AndPhase2AdaptersStatically() {
		var winEngine = new WindowsStoreEngine(new WindowsStoreEngineTests.InMemoryWindowsCertificateStore(), DisallowedOnlyCodeSigningPolicyProvider.Instance);
		var macEngine = new MacOsTrustEngine(new DummyProcessRunner());
		var linuxEngine = new LinuxPkiEngine(new DummyProcessRunner(), NoOpFileOwnershipRestorer.Instance);
		var nssEngine = new NssEngine(DefaultNssProfileLockChecker.Instance, NoOpFileOwnershipRestorer.Instance);
		var policyOptions = new BrowserPolicyRuntimeOptions();

		var all = AdapterRegistry.CreateAll(
			winEngine,
			windowsChromiumPolicyStore: null,
			macEngine,
			linuxEngine,
			nssEngine,
			NoOpFileOwnershipRestorer.Instance,
			policyOptions);

		var ids = all.Select(static a => a.Id).ToHashSet(StringComparer.Ordinal);
		Assert.Contains("os-windows", ids);
		Assert.Contains("os-macos", ids);
		Assert.Contains("os-linux", ids);
		Assert.Contains("os-nixos", ids);
		Assert.Contains(FirefoxAdapter.AdapterId, ids);
		Assert.Contains(ChromiumAdapter.AdapterId, ids);
		Assert.Contains(SafariAdapter.AdapterId, ids);
		Assert.Contains(LinuxUserNssAdapter.AdapterId, ids);
	}

	[Fact]
	public void UserConfigDefaultHasForceBrowserPolicyFalse() {
		Assert.False(UserConfig.Default.ForceBrowserPolicy);
	}

	private sealed class DummyProcessRunner : IProcessRunner {
		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) => new(0, "", "");
	}
}