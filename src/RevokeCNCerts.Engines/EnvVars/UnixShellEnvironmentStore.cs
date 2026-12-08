using System.Text;

using Cysharp.Text;

using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;

namespace RevokeCNCerts.Engines.EnvVars;

public sealed class UnixShellEnvironmentStore(
	IFileOwnershipRestorer ownershipRestorer,
	string? userHomeOverride = null,
	string? systemProfileDirOverride = null) : IEnvironmentStore {
	private const string BeginMarker = "# >>> RevokeCNCerts managed env >>>";
	private const string EndMarker = "# <<< RevokeCNCerts managed env <<<";
	private const string DataPrefix = "# rcc-kv:";
	private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

	public string GetManagedSnippetPath(TargetScope scope) {
		if (scope == TargetScope.User) {
			var home = userHomeOverride ?? PathLayout.ResolveUserHome(PathLayout.DetectCurrentPlatform());
			return Path.Combine(home, ".config", "revokecncerts", "env.sh");
		}

		var profileDir = systemProfileDirOverride ?? "/etc/profile.d";
		return Path.Combine(profileDir, "revokecncerts.sh");
	}

	public string? GetValue(string name, TargetScope scope) {
		var map = ReadManagedMap(GetManagedSnippetPath(scope));
		return map.TryGetValue(name, out var val) ? val : null;
	}

	public void SetValue(string name, string value, TargetScope scope) {
		var snippetPath = GetManagedSnippetPath(scope);
		var isUserScope = scope == TargetScope.User;
		var map = ReadManagedMap(snippetPath);
		map[name] = value;
		WriteManagedSnippet(snippetPath, map, isUserScope);

		if (isUserScope) {
			EnsureUserShellRcHooks(snippetPath);
			WriteFishConfIfInstalled(map);
		}
	}

	public void RemoveValue(string name, TargetScope scope) {
		var snippetPath = GetManagedSnippetPath(scope);
		var isUserScope = scope == TargetScope.User;
		var map = ReadManagedMap(snippetPath);
		if (!map.Remove(name)) {
			return;
		}

		if (map.Count == 0) {
			if (File.Exists(snippetPath)) {
				File.Delete(snippetPath);
			}

			if (isUserScope) {
				RemoveUserShellRcHooks();
				RemoveFishConfIfPresent();
			}

			return;
		}

		WriteManagedSnippet(snippetPath, map, isUserScope);
		if (isUserScope) {
			WriteFishConfIfInstalled(map);
		}
	}

	private static Dictionary<string, string> ReadManagedMap(string snippetPath) {
		var map = new Dictionary<string, string>(StringComparer.Ordinal);
		if (!File.Exists(snippetPath)) {
			return map;
		}

		foreach (var line in File.ReadLines(snippetPath, Encoding.UTF8)) {
			if (!line.StartsWith(DataPrefix, StringComparison.Ordinal)) {
				continue;
			}

			var payload = line[DataPrefix.Length..];
			var eq = payload.IndexOf('=');
			if (eq <= 0) {
				continue;
			}

			var key = payload[..eq];
			var b64 = payload[(eq + 1)..];
			try {
				map[key] = Encoding.UTF8.GetString(Convert.FromBase64String(b64));
			}
			catch (FormatException) {
				// Ignore malformed metadata lines.
			}
		}

		return map;
	}

	private void WriteManagedSnippet(string snippetPath, Dictionary<string, string> map, bool isUserScope) {
		var dir = Path.GetDirectoryName(snippetPath);
		if (!string.IsNullOrEmpty(dir)) {
			FileOwnershipHelper.EnsureUserDirectoryOwned(dir, ownershipRestorer, isUserScope);
		}

		using var sb = ZString.CreateStringBuilder();
		sb.Append("# Managed by RevokeCNCerts - do not edit manually.\n");
		foreach (var key in map.Keys.OrderBy(static k => k, StringComparer.Ordinal)) {
			var val = map[key];
			sb.Append(DataPrefix);
			sb.Append(key);
			sb.Append('=');
			sb.Append(Convert.ToBase64String(Utf8NoBom.GetBytes(val)));
			sb.Append('\n');

			if (string.Equals(key, "NODE_OPTIONS", StringComparison.Ordinal)) {
				foreach (var token in val.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries)) {
					var esc = EscapeSingleQuoted(token);
					sb.Append("case \" ${NODE_OPTIONS:-} \" in *\" ");
					sb.Append(esc);
					sb.Append(" \"*) ;; *) export NODE_OPTIONS=\"${NODE_OPTIONS:+${NODE_OPTIONS} }");
					sb.Append(esc);
					sb.Append("\" ;; esac\n");
				}
			}
			else {
				sb.Append("export ");
				sb.Append(key);
				sb.Append("='");
				sb.Append(EscapeSingleQuoted(val));
				sb.Append("'\n");
			}
		}

		var tmp = snippetPath + ".tmp." + Guid.NewGuid().ToString("N");
		File.WriteAllText(tmp, sb.ToString(), Utf8NoBom);
		File.Move(tmp, snippetPath, overwrite: true);
		if (isUserScope) {
			ownershipRestorer.RestoreUserOwnershipIfSudo(snippetPath);
		}
	}

	private void EnsureUserShellRcHooks(string snippetPath) {
		var home = userHomeOverride ?? PathLayout.ResolveUserHome(PathLayout.DetectCurrentPlatform());
		string[] candidates = [
			Path.Combine(home, ".profile"),
			Path.Combine(home, ".bashrc"),
			Path.Combine(home, ".zshrc")
		];

		var targets = candidates.Where(File.Exists).ToList();
		if (targets.Count == 0) {
			targets.Add(candidates[0]);
		}

		var escapedPath = EscapeSingleQuoted(snippetPath);
		var block = $"{BeginMarker}\n[ -f '{escapedPath}' ] && . '{escapedPath}'\n{EndMarker}\n";

		foreach (var rcFile in targets) {
			var existing = File.Exists(rcFile) ? File.ReadAllText(rcFile, Encoding.UTF8) : string.Empty;
			var stripped = StripManagedBlock(existing);
			var needsNewline = stripped.Length > 0 && !stripped.EndsWith('\n');
			var updated = needsNewline ? stripped + "\n" + block : stripped + block;

			var tmp = rcFile + ".tmp." + Guid.NewGuid().ToString("N");
			File.WriteAllText(tmp, updated, Utf8NoBom);
			File.Move(tmp, rcFile, overwrite: true);
			ownershipRestorer.RestoreUserOwnershipIfSudo(rcFile);
		}
	}

	private void RemoveUserShellRcHooks() {
		var home = userHomeOverride ?? PathLayout.ResolveUserHome(PathLayout.DetectCurrentPlatform());
		string[] candidates = [
			Path.Combine(home, ".profile"),
			Path.Combine(home, ".bashrc"),
			Path.Combine(home, ".zshrc")
		];

		foreach (var rcFile in candidates) {
			if (!File.Exists(rcFile)) {
				continue;
			}

			var existing = File.ReadAllText(rcFile, Encoding.UTF8);
			if (!existing.Contains(BeginMarker, StringComparison.Ordinal)) {
				continue;
			}

			var stripped = StripManagedBlock(existing);
			var tmp = rcFile + ".tmp." + Guid.NewGuid().ToString("N");
			File.WriteAllText(tmp, stripped, Utf8NoBom);
			File.Move(tmp, rcFile, overwrite: true);
			ownershipRestorer.RestoreUserOwnershipIfSudo(rcFile);
		}
	}

	private void WriteFishConfIfInstalled(Dictionary<string, string> map) {
		var home = userHomeOverride ?? PathLayout.ResolveUserHome(PathLayout.DetectCurrentPlatform());
		var fishDir = Path.Combine(home, ".config", "fish");
		if (!Directory.Exists(fishDir)) {
			return;
		}

		var confD = Path.Combine(fishDir, "conf.d");
		FileOwnershipHelper.EnsureUserDirectoryOwned(confD, ownershipRestorer, isUserScope: true);
		var fishFile = Path.Combine(confD, "revokecncerts.fish");

		using var sb = ZString.CreateStringBuilder();
		sb.Append("# Managed by RevokeCNCerts - do not edit manually.\n");
		foreach (var key in map.Keys.OrderBy(static k => k, StringComparer.Ordinal)) {
			var val = map[key];
			if (string.Equals(key, "NODE_OPTIONS", StringComparison.Ordinal)) {
				foreach (var token in val.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries)) {
					var esc = EscapeFishSingleQuoted(token);
					sb.Append("if not string match -q -- '*");
					sb.Append(esc);
					sb.Append("*' \"$NODE_OPTIONS\"\n");
					sb.Append("    set -gx NODE_OPTIONS (string trim -- \"$NODE_OPTIONS ");
					sb.Append(esc);
					sb.Append("\")\n");
					sb.Append("end\n");
				}
			}
			else {
				sb.Append("set -gx ");
				sb.Append(key);
				sb.Append(" '");
				sb.Append(EscapeFishSingleQuoted(val));
				sb.Append("'\n");
			}
		}

		var tmp = fishFile + ".tmp." + Guid.NewGuid().ToString("N");
		File.WriteAllText(tmp, sb.ToString(), Utf8NoBom);
		File.Move(tmp, fishFile, overwrite: true);
		ownershipRestorer.RestoreUserOwnershipIfSudo(fishFile);
	}

	private void RemoveFishConfIfPresent() {
		var home = userHomeOverride ?? PathLayout.ResolveUserHome(PathLayout.DetectCurrentPlatform());
		var fishFile = Path.Combine(home, ".config", "fish", "conf.d", "revokecncerts.fish");
		if (File.Exists(fishFile)) {
			File.Delete(fishFile);
		}
	}

	private static string StripManagedBlock(string content) {
		var start = content.IndexOf(BeginMarker, StringComparison.Ordinal);
		if (start < 0) {
			return content;
		}

		var end = content.IndexOf(EndMarker, start, StringComparison.Ordinal);
		if (end < 0) {
			return content;
		}

		var afterEnd = end + EndMarker.Length;
		if (afterEnd < content.Length && content[afterEnd] == '\r') {
			afterEnd++;
		}

		if (afterEnd < content.Length && content[afterEnd] == '\n') {
			afterEnd++;
		}

		return content[..start] + content[afterEnd..];
	}

	private static string EscapeSingleQuoted(string value) =>
		value.Replace("'", "'\"'\"'", StringComparison.Ordinal);

	private static string EscapeFishSingleQuoted(string value) =>
		value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("'", "\\'", StringComparison.Ordinal);
}
