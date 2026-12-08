using RevokeCNCerts.Core.Models;

namespace RevokeCNCerts.Core.Storage;

public enum HostPlatformKind {
	Windows,
	Linux,
	MacOs
}

public sealed record ScopedPaths(
	string ConfigFile,
	string DataDir,
	string StateFile,
	string BaselineDir,
	string CatalogDir,
	string ManagedBundleFile);

public static class PathLayout {
	public static HostPlatformKind DetectCurrentPlatform() {
		if (OperatingSystem.IsWindows()) {
			return HostPlatformKind.Windows;
		}

		if (OperatingSystem.IsMacOS()) {
			return HostPlatformKind.MacOs;
		}

		return HostPlatformKind.Linux;
	}

	public static string GetCurrentPlatformKey() =>
		DetectCurrentPlatform() switch {
			HostPlatformKind.Windows => "windows",
			HostPlatformKind.MacOs => "macos",
			_ => "linux"
		};

	public static ScopedPaths Resolve(
		TargetScope scope,
		HostPlatformKind? platformOverride = null,
		IReadOnlyDictionary<string, string?>? envOverride = null,
		Func<string, string?>? unixUserHomeResolver = null) {
		var platform = platformOverride ?? DetectCurrentPlatform();
		return platform == HostPlatformKind.Windows
			? ResolveWindows(scope, envOverride)
			: ResolveUnix(scope, platform, envOverride, unixUserHomeResolver);
	}

	public static string ResolveUserHome(
		HostPlatformKind? platformOverride = null,
		IReadOnlyDictionary<string, string?>? envOverride = null,
		Func<string, string?>? unixUserHomeResolver = null) {
		var platform = platformOverride ?? DetectCurrentPlatform();
		if (platform == HostPlatformKind.Windows) {
			var profile = GetEnv("USERPROFILE", envOverride);
			return !string.IsNullOrWhiteSpace(profile)
				? profile
				: Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
		}

		var sudoUser = GetEnv("SUDO_USER", envOverride);
		if (!string.IsNullOrWhiteSpace(sudoUser) && !string.Equals(sudoUser, "root", StringComparison.Ordinal)) {
			var resolved = unixUserHomeResolver is not null
				? unixUserHomeResolver(sudoUser)
				: TryResolvePasswdHome(sudoUser);
			if (!string.IsNullOrWhiteSpace(resolved)) {
				return resolved.TrimEnd('/');
			}

			return platform == HostPlatformKind.MacOs
				? "/Users/" + sudoUser
				: "/home/" + sudoUser;
		}

		var home = GetEnv("HOME", envOverride);
		if (!string.IsNullOrWhiteSpace(home)) {
			return home.TrimEnd('/');
		}

		return Environment.GetFolderPath(Environment.SpecialFolder.UserProfile).TrimEnd('/');
	}

	private static ScopedPaths ResolveWindows(
		TargetScope scope,
		IReadOnlyDictionary<string, string?>? envOverride) {
		string baseDir;
		if (scope == TargetScope.User) {
			var localAppData = GetEnv("LOCALAPPDATA", envOverride);
			if (string.IsNullOrWhiteSpace(localAppData)) {
				var profile = ResolveUserHome(HostPlatformKind.Windows, envOverride);
				localAppData = JoinWindows(profile, "AppData", "Local");
			}

			baseDir = JoinWindows(localAppData, "RevokeCNCerts");
		}
		else {
			var programData = GetEnv("ProgramData", envOverride);
			if (string.IsNullOrWhiteSpace(programData)) {
				programData = @"C:\ProgramData";
			}

			baseDir = JoinWindows(programData, "RevokeCNCerts");
		}

		return new ScopedPaths(
			ConfigFile: JoinWindows(baseDir, "config.json"),
			DataDir: baseDir,
			StateFile: JoinWindows(baseDir, "state.json"),
			BaselineDir: JoinWindows(baseDir, "baseline"),
			CatalogDir: JoinWindows(baseDir, "catalog"),
			ManagedBundleFile: JoinWindows(baseDir, "ca-bundle.pem"));
	}

	private static ScopedPaths ResolveUnix(
		TargetScope scope,
		HostPlatformKind platform,
		IReadOnlyDictionary<string, string?>? envOverride,
		Func<string, string?>? unixUserHomeResolver) {
		if (scope != TargetScope.User) {
			return new ScopedPaths(
				ConfigFile: "/etc/revokecncerts/config.json",
				DataDir: "/var/lib/revokecncerts",
				StateFile: "/var/lib/revokecncerts/state.json",
				BaselineDir: "/var/lib/revokecncerts/baseline",
				CatalogDir: "/var/lib/revokecncerts/catalog",
				ManagedBundleFile: "/var/lib/revokecncerts/ca-bundle.pem");
		}

		var sudoUser = GetEnv("SUDO_USER", envOverride);
		var isSudo = !string.IsNullOrWhiteSpace(sudoUser) && !string.Equals(sudoUser, "root", StringComparison.Ordinal);
		var home = ResolveUserHome(platform, envOverride, unixUserHomeResolver);

		var configRoot = !isSudo ? GetEnv("XDG_CONFIG_HOME", envOverride) : null;
		if (string.IsNullOrWhiteSpace(configRoot)) {
			configRoot = home + "/.config";
		}

		var dataRoot = !isSudo ? GetEnv("XDG_DATA_HOME", envOverride) : null;
		if (string.IsNullOrWhiteSpace(dataRoot)) {
			dataRoot = home + "/.local/share";
		}

		var dataDir = dataRoot.TrimEnd('/') + "/revokecncerts";
		return new ScopedPaths(
			ConfigFile: configRoot.TrimEnd('/') + "/revokecncerts/config.json",
			DataDir: dataDir,
			StateFile: dataDir + "/state.json",
			BaselineDir: dataDir + "/baseline",
			CatalogDir: dataDir + "/catalog",
			ManagedBundleFile: dataDir + "/ca-bundle.pem");
	}

	private static string? TryResolvePasswdHome(string userName) {
		if (OperatingSystem.IsWindows() || !File.Exists("/etc/passwd")) {
			return null;
		}

		foreach (var line in File.ReadLines("/etc/passwd")) {
			if (line.Length == 0 || line[0] == '#') {
				continue;
			}

			var parts = line.Split(':');
			if (parts.Length >= 6 && string.Equals(parts[0], userName, StringComparison.Ordinal)) {
				return parts[5];
			}
		}

		return null;
	}

	private static string? GetEnv(string name, IReadOnlyDictionary<string, string?>? envOverride) {
		if (envOverride is not null) {
			return envOverride.TryGetValue(name, out var value) ? value : null;
		}

		return Environment.GetEnvironmentVariable(name);
	}

	private static string JoinWindows(params string[] segments) =>
		string.Join('\\', segments.Select(static s => s.TrimEnd('\\')));
}