using RevokeCNCerts.Adapters.Browsers;
using RevokeCNCerts.Adapters.Os;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Darwin;
using RevokeCNCerts.Engines.Linux;
using RevokeCNCerts.Engines.Nss;
using RevokeCNCerts.Engines.Windows;

namespace RevokeCNCerts.Adapters;

public static class AdapterRegistry {
	public static IReadOnlyList<ITargetAdapter> CreateAll(
		WindowsStoreEngine? windowsEngine,
		IWindowsChromiumPolicyStore? windowsChromiumPolicyStore,
		MacOsTrustEngine macOsEngine,
		LinuxPkiEngine linuxPkiEngine,
		NssEngine nssEngine,
		IFileOwnershipRestorer ownershipRestorer,
		BrowserPolicyRuntimeOptions browserPolicyOptions) {
		var list = new List<ITargetAdapter>(8);
		if (windowsEngine is not null) {
			list.Add(new WindowsOsAdapter(windowsEngine));
		}

		list.Add(new MacOsOsAdapter(macOsEngine));
		list.Add(new LinuxOsAdapter(linuxPkiEngine));
		list.Add(new NixOsAdapter(ownershipRestorer));
		list.Add(new FirefoxAdapter(nssEngine));
		list.Add(new ChromiumAdapter(windowsEngine, windowsChromiumPolicyStore, macOsEngine, runtimeOptions: browserPolicyOptions));
		list.Add(new SafariAdapter(macOsEngine));
		list.Add(new LinuxUserNssAdapter(nssEngine));
		return list;
	}
}