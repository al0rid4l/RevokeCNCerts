using System.Runtime.CompilerServices;
using System.Text;

using Cysharp.Text;

using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;

namespace RevokeCNCerts.Engines.EnvVars;

public sealed class UnixShellEnvironmentStore(
	IFileOwnershipRestorer ownershipRestorer,
	string? userHomeOverride = null,
	string? systemProfileDirOverride = null,
	HostPlatformKind? platformOverride = null,
	string? macOsEtcDirOverride = null) : IEnvironmentStore {
	private const string BeginMarker = "# >>> RevokeCNCerts managed env >>>";
	private const string EndMarker = "# <<< RevokeCNCerts managed env <<<";
	private const string DataPrefix = "# rcc-kv:";
	private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

	private HostPlatformKind Platform => platformOverride ?? PathLayout.DetectCurrentPlatform();

	public string GetManagedSnippetPath(TargetScope scope) {
		if (scope == TargetScope.User) {
			var home = userHomeOverride ?? PathLayout.ResolveUserHome(Platform);
			return Path.Combine(home, ".config", "revokecncerts", "env.sh");
		}

		if (Platform == HostPlatformKind.MacOs) {
			var etcDir = macOsEtcDirOverride ?? "/etc";
			return Path.Combine(etcDir, "revokecncerts", "env.sh");
		}

		var profileDir = systemProfileDirOverride ?? "/etc/profile.d";
		return Path.Combine(profileDir, "revokecncerts.sh");
	}

	public string? GetValue(string name, TargetScope scope) {
		var snippetPath = GetManagedSnippetPath(scope);
		var map = ReadManagedMap(snippetPath);
		if (!map.TryGetValue(name, out var val)) {
			return null;
		}

		// Verify hook integrity so deleting the RC source block is truthfully detected as Drifted!
		if (scope == TargetScope.User && !HasActiveUserHook()) {
			return null;
		}

		if (scope != TargetScope.User && Platform == HostPlatformKind.MacOs && !HasActiveMacOsSystemHook()) {
			return null;
		}

		return val;
	}

	public void SetValue(string name, string value, TargetScope scope) {
		var snippetPath = GetManagedSnippetPath(scope);
		var isUserScope = scope == TargetScope.User;
		var map = ReadManagedMap(snippetPath);
		map[name] = value;
		WriteManagedSnippet(snippetPath, map, isUserScope);

		if (isUserScope) {
			EnsureShellRcHooks(GetUserRcTargets(createDefaultIfNone: true), snippetPath, isUserScope: true);
			WriteFishConfIfInstalled(map);
		}
		else if (Platform == HostPlatformKind.MacOs) {
			EnsureShellRcHooks(GetMacOsSystemRcTargets(createDefaultIfNone: true), snippetPath, isUserScope: false);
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
				RemoveShellRcHooks(GetUserRcTargets(createDefaultIfNone: false), isUserScope: true);
				RemoveFishConfIfPresent();
			}
			else if (Platform == HostPlatformKind.MacOs) {
				RemoveShellRcHooks(GetMacOsSystemRcTargets(createDefaultIfNone: false), isUserScope: false);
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
					sb.Append("_rcc_tok='");
					sb.Append(esc);
					sb.Append("'\n");
					sb.Append("case \" ${NODE_OPTIONS:-} \" in *\" $_rcc_tok \"*) ;; *) export NODE_OPTIONS=\"${NODE_OPTIONS:+${NODE_OPTIONS} }$_rcc_tok\" ;; esac\n");
				}

				sb.Append("unset _rcc_tok\n");
			}
			else {
				sb.Append("export ");
				sb.Append(key);
				sb.Append("='");
				sb.Append(EscapeSingleQuoted(val));
				sb.Append("'\n");
			}
		}

		WriteFileSymlinkSafe(snippetPath, sb.ToString(), isUserScope);
	}

	private List<string> GetUserRcTargets(bool createDefaultIfNone) {
		var home = userHomeOverride ?? PathLayout.ResolveUserHome(Platform);
		string[] candidates = Platform == HostPlatformKind.MacOs
			? [
				Path.Combine(home, ".zshrc"),
				Path.Combine(home, ".zprofile"),
				Path.Combine(home, ".bashrc"),
				Path.Combine(home, ".profile")
			]
			: [
				Path.Combine(home, ".profile"),
				Path.Combine(home, ".bashrc"),
				Path.Combine(home, ".zshrc")
			];

		var existing = candidates.Where(File.Exists).ToList();
		if (existing.Count == 0 && createDefaultIfNone) {
			existing.Add(candidates[0]);
		}

		return existing;
	}

	private List<string> GetMacOsSystemRcTargets(bool createDefaultIfNone) {
		var etcDir = macOsEtcDirOverride ?? "/etc";
		string[] candidates = [
			Path.Combine(etcDir, "zprofile"),
			Path.Combine(etcDir, "profile"),
			Path.Combine(etcDir, "bashrc")
		];

		var existing = candidates.Where(File.Exists).ToList();
		if (existing.Count == 0 && createDefaultIfNone) {
			existing.Add(candidates[0]);
		}

		return existing;
	}

	private bool HasActiveUserHook() {
		foreach (var rc in GetUserRcTargets(createDefaultIfNone: false)) {
			if (FileContainsMarker(rc)) {
				return true;
			}
		}

		var home = userHomeOverride ?? PathLayout.ResolveUserHome(Platform);
		return File.Exists(Path.Combine(home, ".config", "fish", "conf.d", "revokecncerts.fish"));
	}

	private bool HasActiveMacOsSystemHook() {
		foreach (var rc in GetMacOsSystemRcTargets(createDefaultIfNone: false)) {
			if (FileContainsMarker(rc)) {
				return true;
			}
		}

		return false;
	}

	private static bool FileContainsMarker(string path) {
		try {
			return File.Exists(path) && File.ReadAllText(path, Encoding.UTF8).Contains(BeginMarker, StringComparison.Ordinal);
		}
		catch (IOException) {
			return false;
		}
	}

	private void EnsureShellRcHooks(List<string> targets, string snippetPath, bool isUserScope) {
		var escapedPath = EscapeSingleQuoted(snippetPath);
		var block = $"{BeginMarker}\n[ -f '{escapedPath}' ] && . '{escapedPath}'\n{EndMarker}\n";

		foreach (var rcFile in targets) {
			var existing = File.Exists(rcFile) ? File.ReadAllText(rcFile, Encoding.UTF8) : string.Empty;
			var stripped = StripManagedBlock(existing);
			var needsNewline = stripped.Length > 0 && !stripped.EndsWith('\n');
			var updated = needsNewline ? stripped + "\n" + block : stripped + block;
			WriteFileSymlinkSafe(rcFile, updated, isUserScope);
		}
	}

	private void RemoveShellRcHooks(List<string> targets, bool isUserScope) {
		foreach (var rcFile in targets) {
			if (!File.Exists(rcFile)) {
				continue;
			}

			var existing = File.ReadAllText(rcFile, Encoding.UTF8);
			if (!existing.Contains(BeginMarker, StringComparison.Ordinal)) {
				continue;
			}

			var stripped = StripManagedBlock(existing);
			WriteFileSymlinkSafe(rcFile, stripped, isUserScope);
		}
	}

	private void WriteFishConfIfInstalled(Dictionary<string, string> map) {
		var home = userHomeOverride ?? PathLayout.ResolveUserHome(Platform);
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
					sb.Append("if not contains -- '");
					sb.Append(esc);
					sb.Append("' (string split ' ' -- \"$NODE_OPTIONS\")\n");
					sb.Append("    set -gx NODE_OPTIONS (string trim -- \"$NODE_OPTIONS \"'");
					sb.Append(esc);
					sb.Append("')\n");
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

		WriteFileSymlinkSafe(fishFile, sb.ToString(), isUserScope: true);
	}

	private void RemoveFishConfIfPresent() {
		var home = userHomeOverride ?? PathLayout.ResolveUserHome(Platform);
		var fishFile = Path.Combine(home, ".config", "fish", "conf.d", "revokecncerts.fish");
		if (File.Exists(fishFile)) {
			File.Delete(fishFile);
		}
	}

	private void WriteFileSymlinkSafe(string path, string content, bool isUserScope) {
		var targetPath = ResolveWriteTarget(path);
		var dir = Path.GetDirectoryName(targetPath);
		if (!string.IsNullOrEmpty(dir)) {
			FileOwnershipHelper.EnsureUserDirectoryOwned(dir, ownershipRestorer, isUserScope);
		}

		var tmp = targetPath + ".tmp." + Guid.NewGuid().ToString("N");
		File.WriteAllText(tmp, content, Utf8NoBom);
		if (!isUserScope && !OperatingSystem.IsWindows()) {
			File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
		}

		File.Move(tmp, targetPath, overwrite: true);
		if (isUserScope) {
			ownershipRestorer.RestoreUserOwnershipIfSudo(targetPath);
		}
	}

	private static string ResolveWriteTarget(string path) {
		try {
			var info = new FileInfo(path);
			if (info.LinkTarget is not null) {
				var resolved = info.ResolveLinkTarget(returnFinalTarget: true);
				if (resolved is not null) {
					return resolved.FullName;
				}
			}
		}
		catch (IOException) {
			// Fall back to original path.
		}

		return path;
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

	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	private static string EscapeSingleQuoted(string value) =>
		value.Replace("'", "'\"'\"'", StringComparison.Ordinal);

	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	private static string EscapeFishSingleQuoted(string value) =>
		value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("'", "\\'", StringComparison.Ordinal);
}
