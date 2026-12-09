using RevokeCNCerts.Adapters;
using RevokeCNCerts.Adapters.Browsers;
using RevokeCNCerts.Adapters.Runtimes;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Engines.Darwin;
using RevokeCNCerts.Engines.EnvVars;
using RevokeCNCerts.Engines.Jvm;
using RevokeCNCerts.Engines.Linux;
using RevokeCNCerts.Engines.Nss;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Engines.Schedule;
using RevokeCNCerts.Engines.Windows;

namespace RevokeCNCerts.Cli.Composition;

internal sealed record AppServices(
	RevocationOrchestrator Orchestrator,
	ConfigStore ConfigStore,
	StateLedgerStore StateLedgerStore,
	CaBundleEngine CaBundleEngine,
	IScheduleEngine ScheduleEngine,
	IPrivilegeChecker PrivilegeChecker,
	Func<Uri, string?, ICatalogHttpClient> HttpClientFactory,
	ScopedPaths SystemPaths,
	ScopedPaths UserPaths,
	string BinarySiblingCatalogDir,
	string PlatformKey,
	IFileOwnershipRestorer? OwnershipRestorer = null,
	BrowserPolicyRuntimeOptions? BrowserPolicyOptions = null,
	RuntimeBundleContext? RuntimeBundleContext = null);

internal static class AppCompositionRoot {
	public static AppServices CreateDefault() {
		IFileOwnershipRestorer ownershipRestorer = OperatingSystem.IsWindows()
			? NoOpFileOwnershipRestorer.Instance
			: new UnixSudoOwnershipRestorer();

		var processRunner = ProcessRunner.Instance;
		var privilegeChecker = DefaultPrivilegeChecker.Instance;
		var baselineBackup = new BaselineBackupManager(ownershipRestorer);

		WindowsStoreEngine? windowsEngine = OperatingSystem.IsWindows()
			? new WindowsStoreEngine(new NativeWindowsCertificateStore(), DisallowedOnlyCodeSigningPolicyProvider.Instance)
			: null;
		IWindowsChromiumPolicyStore? windowsChromiumStore = OperatingSystem.IsWindows()
			? new NativeWindowsChromiumPolicyStore()
			: null;
		IEnvironmentStore envStore = OperatingSystem.IsWindows()
			? new WindowsEnvironmentStore()
			: new UnixShellEnvironmentStore(ownershipRestorer);

		var macOsEngine = new MacOsTrustEngine(processRunner);
		var linuxPkiEngine = new LinuxPkiEngine(processRunner, ownershipRestorer);
		var nssEngine = new NssEngine(DefaultNssProfileLockChecker.Instance, ownershipRestorer);
		var jvmEngine = new JvmCacertsEngine(processRunner, ownershipRestorer);
		var envVarEngine = new EnvVarEngine(envStore);
		var caBundleEngine = new CaBundleEngine(ownershipRestorer);

		var systemPaths = PathLayout.Resolve(TargetScope.System);
		var userPaths = PathLayout.Resolve(TargetScope.User);
		var binarySiblingCatalog = Path.Combine(AppContext.BaseDirectory, "catalog");

		var browserPolicyOptions = new BrowserPolicyRuntimeOptions();
		var runtimeBundleContext = new RuntimeBundleContext(systemPaths.ManagedBundleFile, userPaths.ManagedBundleFile);

		var adapters = AdapterRegistry.CreateAll(
			windowsEngine,
			windowsChromiumStore,
			macOsEngine,
			linuxPkiEngine,
			nssEngine,
			jvmEngine,
			envVarEngine,
			caBundleEngine,
			runtimeBundleContext,
			DefaultRuntimeExecutableLocator.Instance,
			processRunner,
			ownershipRestorer,
			browserPolicyOptions);

		var platformKey = PathLayout.GetCurrentPlatformKey();
		var orchestrator = new RevocationOrchestrator(adapters, privilegeChecker, baselineBackup, platformKey);

		return new AppServices(
			Orchestrator: orchestrator,
			ConfigStore: new ConfigStore(ownershipRestorer),
			StateLedgerStore: new StateLedgerStore(ownershipRestorer),
			CaBundleEngine: caBundleEngine,
			ScheduleEngine: new NativeScheduleEngine(processRunner, ownershipRestorer, platformKey),
			PrivilegeChecker: privilegeChecker,
			HttpClientFactory: static (baseUrl, proxy) => new RestFetchCatalogHttpClient(baseUrl, proxy),
			SystemPaths: systemPaths,
			UserPaths: userPaths,
			BinarySiblingCatalogDir: binarySiblingCatalog,
			PlatformKey: platformKey,
			OwnershipRestorer: ownershipRestorer,
			BrowserPolicyOptions: browserPolicyOptions,
			RuntimeBundleContext: runtimeBundleContext);
	}
}
