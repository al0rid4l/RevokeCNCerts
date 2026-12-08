using RevokeCNCerts.Core.Models;

namespace RevokeCNCerts.Adapters.Runtimes;

public sealed class RuntimeBundleContext(string systemBundlePath, string userBundlePath) {
	public string SystemBundlePath { get; } = systemBundlePath;
	public string UserBundlePath { get; } = userBundlePath;
	public string? ActiveBaseRootsPemPath { get; set; }

	public string GetBundlePath(TargetScope scope) =>
		scope == TargetScope.User ? UserBundlePath : SystemBundlePath;
}
