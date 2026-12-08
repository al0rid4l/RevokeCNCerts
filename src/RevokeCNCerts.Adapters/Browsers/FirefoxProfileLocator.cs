using System.Diagnostics.CodeAnalysis;

using RevokeCNCerts.Core.Storage;

namespace RevokeCNCerts.Adapters.Browsers;

public sealed record DiscoveredNssProfile(string ProfileDir, string DisplayName);

public static class FirefoxProfileLocator {
	public static IReadOnlyList<string> GetDefaultRoots(HostPlatformKind? platformOverride = null, string? userHomeOverride = null) {
		var platform = platformOverride ?? PathLayout.DetectCurrentPlatform();
		var home = userHomeOverride ?? PathLayout.ResolveUserHome(platform);

		if (platform == HostPlatformKind.Windows) {
			var appData = Environment.GetEnvironmentVariable("APPDATA");
			if (string.IsNullOrWhiteSpace(appData)) {
				appData = Path.Combine(home, "AppData", "Roaming");
			}

			return [
				Path.Combine(appData, "Mozilla", "Firefox"),
				Path.Combine(appData, "librewolf"),
				Path.Combine(appData, "zen")
			];
		}

		if (platform == HostPlatformKind.MacOs) {
			var appSupport = Path.Combine(home, "Library", "Application Support");
			return [
				Path.Combine(appSupport, "Firefox"),
				Path.Combine(appSupport, "LibreWolf"),
				Path.Combine(appSupport, "zen")
			];
		}

		return [
			Path.Combine(home, ".mozilla", "firefox"),
			Path.Combine(home, ".librewolf"),
			Path.Combine(home, ".zen"),
			Path.Combine(home, "snap", "firefox", "common", ".mozilla", "firefox"),
			Path.Combine(home, ".var", "app", "org.mozilla.firefox", ".mozilla", "firefox"),
			Path.Combine(home, ".var", "app", "io.gitlab.librewolf-community", ".librewolf"),
			Path.Combine(home, ".var", "app", "app.zen_browser.zen", ".zen")
		];
	}

	public static IReadOnlyList<DiscoveredNssProfile> DiscoverProfiles(IReadOnlyList<string> rootDirs) {
		var seen = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
		var results = new List<DiscoveredNssProfile>();

		foreach (var root in rootDirs) {
			if (!Directory.Exists(root)) {
				continue;
			}

			var iniPath = Path.Combine(root, "profiles.ini");
			if (File.Exists(iniPath)) {
				foreach (var profile in ParseProfilesIni(root, iniPath)) {
					if (HasNssDatabase(profile.ProfileDir) && seen.Add(profile.ProfileDir)) {
						results.Add(profile);
					}
				}
			}

			// Fallback: scan direct subdirectories & Profiles/* for cert9.db + key4.db
			ScanSubdirectories(root, seen, results);
			var profilesSub = Path.Combine(root, "Profiles");
			if (Directory.Exists(profilesSub)) {
				ScanSubdirectories(profilesSub, seen, results);
			}
		}

		return results;
	}

	private static IEnumerable<DiscoveredNssProfile> ParseProfilesIni(string rootDir, string iniPath) {
		string? currentName = null;
		string? currentPath = null;
		var isRelative = true;

		foreach (var rawLine in File.ReadLines(iniPath)) {
			var line = rawLine.Trim();
			if (line.Length == 0 || line[0] is '#' or ';') {
				continue;
			}

			if (line[0] == '[' && line[^1] == ']') {
				if (TryBuildProfile(rootDir, currentName, currentPath, isRelative, out var built)) {
					yield return built;
				}

				currentName = null;
				currentPath = null;
				isRelative = true;
				continue;
			}

			var eq = line.IndexOf('=');
			if (eq <= 0) {
				continue;
			}

			var key = line[..eq].Trim();
			var val = line[(eq + 1)..].Trim();
			if (string.Equals(key, "Name", StringComparison.OrdinalIgnoreCase)) {
				currentName = val;
			}
			else if (string.Equals(key, "Path", StringComparison.OrdinalIgnoreCase)) {
				currentPath = val;
			}
			else if (string.Equals(key, "IsRelative", StringComparison.OrdinalIgnoreCase)) {
				isRelative = !string.Equals(val, "0", StringComparison.Ordinal);
			}
		}

		if (TryBuildProfile(rootDir, currentName, currentPath, isRelative, out var last)) {
			yield return last;
		}
	}

	private static bool TryBuildProfile(
		string rootDir,
		string? name,
		string? path,
		bool isRelative,
		[MaybeNullWhen(false)] out DiscoveredNssProfile profile) {
		profile = null;
		if (string.IsNullOrWhiteSpace(path)) {
			return false;
		}

		var normalized = path.Replace('/', Path.DirectorySeparatorChar);
		var fullPath = Path.GetFullPath(isRelative ? Path.Combine(rootDir, normalized) : normalized);
		var display = string.IsNullOrWhiteSpace(name) ? Path.GetFileName(fullPath) : name;
		profile = new DiscoveredNssProfile(fullPath, $"Firefox Profile ({display})");
		return true;
	}

	private static void ScanSubdirectories(string parentDir, HashSet<string> seen, List<DiscoveredNssProfile> results) {
		try {
			foreach (var sub in Directory.EnumerateDirectories(parentDir)) {
				var full = Path.GetFullPath(sub);
				if (HasNssDatabase(full) && seen.Add(full)) {
					results.Add(new DiscoveredNssProfile(full, $"Firefox Profile ({Path.GetFileName(full)})"));
				}
			}
		}
		catch (IOException) {
			// Skip unreadable profile directories.
		}
		catch (UnauthorizedAccessException) {
			// Skip inaccessible profile directories.
		}
	}

	private static bool HasNssDatabase(string dir) =>
		File.Exists(Path.Combine(dir, "cert9.db")) && File.Exists(Path.Combine(dir, "key4.db"));
}