using RevokeCNCerts.Core.Storage;

namespace RevokeCNCerts.Adapters.Runtimes;

public interface IRuntimeExecutableLocator {
	string? FindExecutable(params string[] commandNames);
}

public sealed class DefaultRuntimeExecutableLocator : IRuntimeExecutableLocator {
	public static readonly DefaultRuntimeExecutableLocator Instance = new();

	public string? FindExecutable(params string[] commandNames) {
		var searchDirs = BuildSearchDirs();
		var isWindows = OperatingSystem.IsWindows();

		foreach (var rawName in commandNames) {
			if (string.IsNullOrWhiteSpace(rawName)) {
				continue;
			}

			string[] candidates = isWindows && !rawName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !rawName.EndsWith(".cmd", StringComparison.OrdinalIgnoreCase)
				? [rawName + ".exe", rawName + ".cmd", rawName]
				: [rawName];

			foreach (var dir in searchDirs) {
				foreach (var candidate in candidates) {
					var full = Path.Combine(dir, candidate);
					if (File.Exists(full)) {
						return full;
					}
				}
			}
		}

		return null;
	}

	private static List<string> BuildSearchDirs() {
		var dirs = new List<string>();
		var seen = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

		var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
		foreach (var part in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)) {
			var trimmed = part.Trim().Trim('"');
			if (trimmed.Length > 0 && Directory.Exists(trimmed) && seen.Add(trimmed)) {
				dirs.Add(trimmed);
			}
		}

		var home = PathLayout.ResolveUserHome(PathLayout.DetectCurrentPlatform());
		var extra = new List<string> {
			Path.Combine(home, ".deno", "bin"),
			Path.Combine(home, ".bun", "bin"),
			Path.Combine(home, ".cargo", "bin"),
			Path.Combine(home, ".ghcup", "bin"),
			Path.Combine(home, ".local", "share", "mise", "shims"),
			Path.Combine(home, ".local", "bin")
		};
		if (!OperatingSystem.IsWindows()) {
			extra.Add("/opt/homebrew/bin");
			extra.Add("/usr/local/bin");
		}

		foreach (var dir in extra) {
			if (Directory.Exists(dir) && seen.Add(dir)) {
				dirs.Add(dir);
			}
		}

		return dirs;
	}
}
