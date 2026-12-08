using RevokeCNCerts.Adapters.Os;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Darwin;
using RevokeCNCerts.Engines.Linux;
using RevokeCNCerts.Engines.Windows;

namespace RevokeCNCerts.Adapters;

public static class AdapterRegistry {
	public static IReadOnlyList<ITargetAdapter> CreateAll(
		WindowsStoreEngine? windowsEngine,
		MacOsTrustEngine macOsEngine,
		LinuxPkiEngine linuxPkiEngine,
		IFileOwnershipRestorer ownershipRestorer) {
		var list = new List<ITargetAdapter>(4);
		if (windowsEngine is not null) {
			list.Add(new WindowsOsAdapter(windowsEngine));
		}

		list.Add(new MacOsOsAdapter(macOsEngine));
		list.Add(new LinuxOsAdapter(linuxPkiEngine));
		list.Add(new NixOsAdapter(ownershipRestorer));
		return list;
	}
}