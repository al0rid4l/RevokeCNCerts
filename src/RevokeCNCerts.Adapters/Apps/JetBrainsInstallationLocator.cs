using RevokeCNCerts.Adapters.Runtimes;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Jvm;

namespace RevokeCNCerts.Adapters.Apps;

public static class JetBrainsInstallationLocator {
	private const int MaxScanDepth = 4;

	public static IReadOnlyList<string> GetDefaultSearchRoots(
		HostPlatformKind? platformOverride = null,
		string? userHomeOverride = null) {
		var platform = platformOverride ?? PathLayout.DetectCurrentPlatform();
		var home = userHomeOverride ?? PathLayout.ResolveUserHome(platform);
		var roots = new List<string>();

		if (platform == HostPlatformKind.Windows) {
			var localAppData = userHomeOverride is not null
				? Path.Combine(home, "AppData", "Local")
				: Environment.GetEnvironmentVariable("LOCALAPPDATA");
			if (string.IsNullOrWhiteSpace(localAppData)) {
				localAppData = Path.Combine(home, "AppData", "Local");
			}

			roots.Add(Path.Combine(localAppData, "Programs"));
			roots.Add(Path.Combine(localAppData, "JetBrains", "Toolbox", "apps"));

			var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
			if (!string.IsNullOrWhiteSpace(programFiles)) {
				roots.Add(Path.Combine(programFiles, "JetBrains"));
				roots.Add(Path.Combine(programFiles, "Android"));
			}

			return roots;
		}

		if (platform == HostPlatformKind.MacOs) {
			roots.Add("/Applications");
			roots.Add(Path.Combine(home, "Applications"));
			roots.Add(Path.Combine(home, "Applications", "JetBrains Toolbox"));
			roots.Add(Path.Combine(home, "Library", "Application Support", "JetBrains", "Toolbox", "apps"));
			return roots;
		}

		roots.Add(Path.Combine(home, ".local", "share", "JetBrains", "Toolbox", "apps"));
		roots.Add("/opt/jetbrains");
		roots.Add("/opt/android-studio");
		return roots;
	}

	public static IReadOnlyList<DiscoveredJvmInstallation> Discover(
		IReadOnlyList<string> searchRoots,
		string? userHomeOverride = null) {
		var platform = PathLayout.DetectCurrentPlatform();
		var rawHome = userHomeOverride ?? PathLayout.ResolveUserHome(platform);
		var canonicalUserHome = JvmInstallationLocator.ResolveCanonicalDirectoryPath(rawHome);
		var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
		var seen = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
		var results = new List<DiscoveredJvmInstallation>();

		foreach (var root in searchRoots) {
			if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) {
				continue;
			}

			ScanDirectory(root, 0, canonicalUserHome, comparison, seen, results);
		}

		return results;
	}

	private static void ScanDirectory(
		string dir,
		int depth,
		string canonicalUserHome,
		StringComparison comparison,
		HashSet<string> seen,
		List<DiscoveredJvmInstallation> results) {
		TryAddIdeDir(dir, canonicalUserHome, comparison, seen, results);

		// Never recurse inside macOS .app bundles after checking Contents/jbr & Contents/jre!
		if (depth >= MaxScanDepth || dir.EndsWith(".app", StringComparison.OrdinalIgnoreCase)) {
			return;
		}

		IEnumerable<string> subDirs;
		try {
			subDirs = Directory.EnumerateDirectories(dir);
		}
		catch (IOException) {
			return;
		}
		catch (UnauthorizedAccessException) {
			return;
		}

		foreach (var sub in subDirs) {
			var name = Path.GetFileName(sub);
			if (string.Equals(name, "jbr", StringComparison.OrdinalIgnoreCase)
				|| string.Equals(name, "jre", StringComparison.OrdinalIgnoreCase)
				|| string.Equals(name, "plugins", StringComparison.OrdinalIgnoreCase)
				|| string.Equals(name, "lib", StringComparison.OrdinalIgnoreCase)) {
				continue;
			}

			ScanDirectory(sub, depth + 1, canonicalUserHome, comparison, seen, results);
		}
	}

	private static void TryAddIdeDir(
		string ideDir,
		string canonicalUserHome,
		StringComparison comparison,
		HashSet<string> seen,
		List<DiscoveredJvmInstallation> results) {
		string[] candidates = [
			Path.Combine(ideDir, "jbr", "lib", "security", "cacerts"),
			Path.Combine(ideDir, "jre", "lib", "security", "cacerts"),
			Path.Combine(ideDir, "Contents", "jbr", "Contents", "Home", "lib", "security", "cacerts"),
			Path.Combine(ideDir, "Contents", "jre", "Contents", "Home", "lib", "security", "cacerts")
		];

		foreach (var candidate in candidates) {
			if (!File.Exists(candidate)) {
				continue;
			}

			var keytoolPath = JvmCacertsEngine.FindSiblingKeytool(candidate);
			var canonicalCacerts = JvmInstallationLocator.ResolveCanonicalFilePath(candidate);
			if (!seen.Add(canonicalCacerts)) {
				continue;
			}

			var normalizedHome = canonicalUserHome.EndsWith(Path.DirectorySeparatorChar)
				? canonicalUserHome
				: canonicalUserHome + Path.DirectorySeparatorChar;
			var scope = canonicalCacerts.StartsWith(normalizedHome, comparison) ? TargetScope.User : TargetScope.System;
			var ideName = Path.GetFileName(Path.TrimEndingDirectorySeparator(Path.GetFullPath(ideDir)));
			results.Add(new DiscoveredJvmInstallation(canonicalCacerts, $"JetBrains / Android Studio JBR ({ideName})", scope, keytoolPath));
		}
	}
}
