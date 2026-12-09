using RevokeCNCerts.Adapters.Browsers;
using RevokeCNCerts.Core.Storage;

namespace RevokeCNCerts.Adapters.Apps;

public static class ThunderbirdProfileLocator {
	public static IReadOnlyList<string> GetDefaultRoots(
		HostPlatformKind? platformOverride = null,
		string? userHomeOverride = null) {
		var platform = platformOverride ?? PathLayout.DetectCurrentPlatform();
		var home = userHomeOverride ?? PathLayout.ResolveUserHome(platform);

		if (platform == HostPlatformKind.Windows) {
			var appData = userHomeOverride is not null
				? Path.Combine(home, "AppData", "Roaming")
				: Environment.GetEnvironmentVariable("APPDATA");
			if (string.IsNullOrWhiteSpace(appData)) {
				appData = Path.Combine(home, "AppData", "Roaming");
			}

			return [Path.Combine(appData, "Thunderbird")];
		}

		if (platform == HostPlatformKind.MacOs) {
			return [Path.Combine(home, "Library", "Thunderbird")];
		}

		return [
			Path.Combine(home, ".thunderbird"),
			Path.Combine(home, "snap", "thunderbird", "common", ".thunderbird"),
			Path.Combine(home, ".var", "app", "org.mozilla.Thunderbird", ".thunderbird")
		];
	}

	public static IReadOnlyList<DiscoveredNssProfile> DiscoverProfiles(IReadOnlyList<string> rootDirs) {
		var raw = FirefoxProfileLocator.DiscoverProfiles(rootDirs);
		var renamed = new List<DiscoveredNssProfile>(raw.Count);
		foreach (var item in raw) {
			var display = item.DisplayName.StartsWith("Firefox Profile ", StringComparison.Ordinal)
				? "Thunderbird Profile " + item.DisplayName["Firefox Profile ".Length..]
				: item.DisplayName;
			renamed.Add(new DiscoveredNssProfile(item.ProfileDir, display));
		}

		return renamed;
	}
}
