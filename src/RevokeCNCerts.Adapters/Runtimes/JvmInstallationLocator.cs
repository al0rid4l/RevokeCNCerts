using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;

namespace RevokeCNCerts.Adapters.Runtimes;

public sealed record DiscoveredJvmInstallation(
	string CacertsPath,
	string DisplayName,
	TargetScope Scope);

public static class JvmInstallationLocator {
	public static IReadOnlyList<string> GetDefaultSearchRoots(
		HostPlatformKind? platformOverride = null,
		string? userHomeOverride = null) {
		var platform = platformOverride ?? PathLayout.DetectCurrentPlatform();
		var home = userHomeOverride ?? PathLayout.ResolveUserHome(platform);
		var roots = new List<string>();

		var javaHome = Environment.GetEnvironmentVariable("JAVA_HOME");
		if (!string.IsNullOrWhiteSpace(javaHome)) {
			roots.Add(javaHome);
		}

		if (platform == HostPlatformKind.Windows) {
			var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
			if (!string.IsNullOrWhiteSpace(programFiles)) {
				roots.Add(Path.Combine(programFiles, "Java"));
				roots.Add(Path.Combine(programFiles, "Eclipse Adoptium"));
				roots.Add(Path.Combine(programFiles, "Microsoft"));
				roots.Add(Path.Combine(programFiles, "Zulu"));
				roots.Add(Path.Combine(programFiles, "BellSoft"));
				roots.Add(Path.Combine(programFiles, "Amazon Corretto"));
				roots.Add(Path.Combine(programFiles, "Semeru"));
			}

			roots.Add(Path.Combine(home, ".jdks"));
			roots.Add(Path.Combine(home, ".sdkman", "candidates", "java"));
			roots.Add(Path.Combine(home, "scoop", "apps"));
			return roots;
		}

		if (platform == HostPlatformKind.MacOs) {
			roots.Add("/Library/Java/JavaVirtualMachines");
			roots.Add("/opt/homebrew/opt");
			roots.Add("/usr/local/opt");
			roots.Add(Path.Combine(home, ".sdkman", "candidates", "java"));
			roots.Add(Path.Combine(home, ".local", "share", "mise", "installs", "java"));
			roots.Add(Path.Combine(home, ".jdks"));
			return roots;
		}

		roots.Add("/usr/lib/jvm");
		roots.Add("/usr/java");
		roots.Add("/opt/java");
		roots.Add(Path.Combine(home, ".sdkman", "candidates", "java"));
		roots.Add(Path.Combine(home, ".local", "share", "mise", "installs", "java"));
		roots.Add(Path.Combine(home, ".jdks"));
		return roots;
	}

	public static IReadOnlyList<DiscoveredJvmInstallation> Discover(
		IReadOnlyList<string> searchRoots,
		string? userHomeOverride = null) {
		var platform = PathLayout.DetectCurrentPlatform();
		var userHome = Path.GetFullPath(userHomeOverride ?? PathLayout.ResolveUserHome(platform));
		var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
		var seen = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
		var results = new List<DiscoveredJvmInstallation>();

		foreach (var root in searchRoots) {
			if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) {
				continue;
			}

			TryAddJdkHome(root, userHome, comparison, seen, results);

			IEnumerable<string> subDirs;
			try {
				subDirs = Directory.EnumerateDirectories(root);
			}
			catch (IOException) {
				continue;
			}
			catch (UnauthorizedAccessException) {
				continue;
			}

			foreach (var sub in subDirs) {
				TryAddJdkHome(sub, userHome, comparison, seen, results);
				// macOS .jdk bundle layout: <dir>/Contents/Home
				TryAddJdkHome(Path.Combine(sub, "Contents", "Home"), userHome, comparison, seen, results);
				// Scoop layout: <root>/<app>/current
				TryAddJdkHome(Path.Combine(sub, "current"), userHome, comparison, seen, results);
				// Homebrew formula layout: /opt/homebrew/opt/openjdk*/libexec/openjdk.jdk/Contents/Home
				TryAddJdkHome(Path.Combine(sub, "libexec", "openjdk.jdk", "Contents", "Home"), userHome, comparison, seen, results);
			}
		}

		return results;
	}

	private static void TryAddJdkHome(
		string jdkHome,
		string userHome,
		StringComparison comparison,
		HashSet<string> seen,
		List<DiscoveredJvmInstallation> results) {
		if (!Directory.Exists(jdkHome)) {
			return;
		}

		string[] candidates = [
			Path.Combine(jdkHome, "lib", "security", "cacerts"),
			Path.Combine(jdkHome, "jre", "lib", "security", "cacerts")
		];

		foreach (var candidate in candidates) {
			if (!File.Exists(candidate)) {
				continue;
			}

			var canonical = ResolveCanonicalPath(candidate);
			if (!seen.Add(canonical)) {
				continue;
			}

			var scope = IsUnderDirectory(canonical, userHome, comparison) ? TargetScope.User : TargetScope.System;
			var jdkName = ExtractJdkDisplayName(jdkHome);
			results.Add(new DiscoveredJvmInstallation(canonical, $"JVM cacerts ({jdkName})", scope));
		}
	}

	private static string ResolveCanonicalPath(string path) {
		var full = Path.GetFullPath(path);
		try {
			var info = new FileInfo(full);
			if (info.LinkTarget is not null) {
				var resolved = info.ResolveLinkTarget(returnFinalTarget: true);
				if (resolved is not null) {
					return Path.GetFullPath(resolved.FullName);
				}
			}
		}
		catch (IOException) {
			// Fall back to full path.
		}

		return full;
	}

	private static bool IsUnderDirectory(string path, string dir, StringComparison comparison) {
		var normalizedDir = dir.EndsWith(Path.DirectorySeparatorChar)
			? dir
			: dir + Path.DirectorySeparatorChar;
		return path.StartsWith(normalizedDir, comparison);
	}

	private static string ExtractJdkDisplayName(string jdkHome) {
		var trimmed = Path.TrimEndingDirectorySeparator(Path.GetFullPath(jdkHome));
		var name = Path.GetFileName(trimmed);
		if (string.Equals(name, "Home", StringComparison.OrdinalIgnoreCase)) {
			var contents = Path.GetDirectoryName(trimmed);
			var bundle = contents is null ? null : Path.GetDirectoryName(contents);
			if (!string.IsNullOrWhiteSpace(bundle)) {
				return Path.GetFileName(bundle);
			}
		}

		return string.IsNullOrWhiteSpace(name) ? trimmed : name;
	}
}
