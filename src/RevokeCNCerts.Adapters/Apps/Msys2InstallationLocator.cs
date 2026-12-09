using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;

namespace RevokeCNCerts.Adapters.Apps;

public sealed record DiscoveredMsys2Installation(
	string RootDir,
	string DisplayName,
	TargetScope Scope,
	string? SubsystemName = null);

public static class Msys2InstallationLocator {
	private static readonly string[] KnownSubsystems = ["ucrt64", "mingw64", "clang64", "mingw32", "clangarm64"];

	public static IReadOnlyList<string> GetDefaultCandidateRoots(string? userHomeOverride = null) {
		var home = userHomeOverride ?? PathLayout.ResolveUserHome(HostPlatformKind.Windows);
		var candidates = new List<string>();

		var envRoot = Environment.GetEnvironmentVariable("MSYS2_ROOT");
		if (!string.IsNullOrWhiteSpace(envRoot)) {
			candidates.Add(envRoot);
		}

		candidates.Add(@"C:\msys64");
		candidates.Add(@"C:\msys32");
		candidates.Add(@"C:\tools\msys64");
		candidates.Add(@"C:\Devtools\Msys2");
		candidates.Add(Path.Combine(home, "scoop", "apps", "msys2", "current"));
		candidates.Add(Path.Combine(home, "msys64"));

		var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
		foreach (var part in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)) {
			var dir = part.Trim().Trim('"');
			if (dir.Length == 0 || !Directory.Exists(dir)) {
				continue;
			}

			var cursor = new DirectoryInfo(dir);
			for (var depth = 0; depth < 4 && cursor is not null; depth++) {
				if (IsMsys2Root(cursor.FullName)) {
					candidates.Add(cursor.FullName);
					break;
				}

				cursor = cursor.Parent;
			}
		}

		return candidates;
	}

	public static IReadOnlyList<DiscoveredMsys2Installation> Discover(
		IReadOnlyList<string> candidateRoots,
		string? userHomeOverride = null) {
		var home = Path.GetFullPath(userHomeOverride ?? PathLayout.ResolveUserHome(HostPlatformKind.Windows));
		var normalizedHome = home.EndsWith(Path.DirectorySeparatorChar) ? home : home + Path.DirectorySeparatorChar;
		var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		var results = new List<DiscoveredMsys2Installation>();

		foreach (var candidate in candidateRoots) {
			if (string.IsNullOrWhiteSpace(candidate) || !Directory.Exists(candidate)) {
				continue;
			}

			var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(candidate));
			if (!IsMsys2Root(full) || !seen.Add(full)) {
				continue;
			}

			var scope = full.StartsWith(normalizedHome, StringComparison.OrdinalIgnoreCase)
				? TargetScope.User
				: TargetScope.System;
			results.Add(new DiscoveredMsys2Installation(full, $"MSYS2 p11-kit ({full})", scope));

			// Also discover installed MinGW subsystems that maintain independent etc/pki/ca-trust trees.
			foreach (var subsys in KnownSubsystems) {
				var subRoot = Path.Combine(full, subsys);
				if (Directory.Exists(Path.Combine(subRoot, "etc", "pki", "ca-trust", "source"))
					&& File.Exists(Path.Combine(subRoot, "bin", "update-ca-trust"))
					&& seen.Add(subRoot)) {
					results.Add(new DiscoveredMsys2Installation(
						subRoot,
						$"MSYS2 {subsys} p11-kit ({subRoot})",
						scope,
						subsys));
				}
			}
		}

		return results;
	}

	internal static bool IsMsys2Root(string dir) =>
		Directory.Exists(Path.Combine(dir, "etc", "pki", "ca-trust", "source"))
		&& File.Exists(Path.Combine(dir, "usr", "bin", "update-ca-trust"))
		&& (File.Exists(Path.Combine(dir, "usr", "bin", "bash.exe"))
			|| File.Exists(Path.Combine(dir, "usr", "bin", "sh.exe")));
}
