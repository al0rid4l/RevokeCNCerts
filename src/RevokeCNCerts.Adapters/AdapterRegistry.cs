using RevokeCNCerts.Adapters.Apps;
using RevokeCNCerts.Adapters.Browsers;
using RevokeCNCerts.Adapters.Os;
using RevokeCNCerts.Adapters.Runtimes;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Engines.Darwin;
using RevokeCNCerts.Engines.EnvVars;
using RevokeCNCerts.Engines.Jvm;
using RevokeCNCerts.Engines.Linux;
using RevokeCNCerts.Engines.Nss;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Engines.Windows;

namespace RevokeCNCerts.Adapters;

public static class AdapterRegistry {
	public static IReadOnlyList<ITargetAdapter> CreateAll(
		WindowsStoreEngine? windowsEngine,
		IWindowsChromiumPolicyStore? windowsChromiumPolicyStore,
		MacOsTrustEngine macOsEngine,
		LinuxPkiEngine linuxPkiEngine,
		NssEngine nssEngine,
		JvmCacertsEngine jvmEngine,
		EnvVarEngine envVarEngine,
		CaBundleEngine caBundleEngine,
		RuntimeBundleContext runtimeBundleContext,
		IRuntimeExecutableLocator executableLocator,
		IProcessRunner processRunner,
		IFileOwnershipRestorer ownershipRestorer,
		BrowserPolicyRuntimeOptions browserPolicyOptions) {
		var list = new List<ITargetAdapter>(26);

		// Phase 1: Operating Systems
		if (windowsEngine is not null) {
			list.Add(new WindowsOsAdapter(windowsEngine));
		}

		list.Add(new MacOsOsAdapter(macOsEngine));
		list.Add(new LinuxOsAdapter(linuxPkiEngine));
		list.Add(new NixOsAdapter(ownershipRestorer));

		// Phase 2: Browsers
		list.Add(new FirefoxAdapter(nssEngine));
		list.Add(new ChromiumAdapter(windowsEngine, windowsChromiumPolicyStore, macOsEngine, runtimeOptions: browserPolicyOptions));
		list.Add(new SafariAdapter(macOsEngine));
		list.Add(new LinuxUserNssAdapter(nssEngine));

		// Phase 3: Language Runtimes
		var osTrustChecker = new OsTrustInheritanceChecker(windowsEngine, macOsEngine, linuxPkiEngine);
		list.Add(new JvmAdapter(jvmEngine));
		list.Add(new PythonAdapter(envVarEngine, caBundleEngine, runtimeBundleContext, executableLocator));
		list.Add(new NodeJsAdapter(envVarEngine, caBundleEngine, runtimeBundleContext, executableLocator));
		list.Add(new DenoAdapter(envVarEngine, osTrustChecker, executableLocator));
		list.Add(new BunAdapter(runtimeBundleContext, executableLocator));
		foreach (var inheritedRuntime in OsInheritedRuntimeAdapter.CreateStandardSet(osTrustChecker, executableLocator)) {
			list.Add(inheritedRuntime);
		}

		// Phase 4: Common Desktop & Developer Applications
		list.Add(new ThunderbirdAdapter(nssEngine));
		list.Add(new GitAdapter(processRunner, osTrustChecker, executableLocator));
		list.Add(new Msys2Adapter(processRunner, ownershipRestorer));
		foreach (var containerHost in ContainerHostAdapter.CreateStandardSet(osTrustChecker, executableLocator)) {
			list.Add(containerHost);
		}

		list.Add(new JetBrainsAdapter(jvmEngine));

		return list;
	}
}
