using System.Globalization;
using System.Runtime.InteropServices;

namespace RevokeCNCerts.Core.Storage;

public interface IFileOwnershipRestorer {
	void RestoreUserOwnershipIfSudo(string path);
}

public static class FileOwnershipHelper {
	public static void EnsureUserDirectoryOwned(string directoryPath, IFileOwnershipRestorer restorer, bool isUserScope) {
		if (!isUserScope) {
			Directory.CreateDirectory(directoryPath);
			return;
		}

		var missingAncestors = new List<string>();
		var current = Path.GetFullPath(directoryPath);
		while (!string.IsNullOrEmpty(current) && !Directory.Exists(current)) {
			missingAncestors.Add(current);
			var parent = Path.GetDirectoryName(current);
			if (string.Equals(parent, current, StringComparison.Ordinal)) {
				break;
			}

			current = parent ?? "";
		}

		Directory.CreateDirectory(directoryPath);
		for (var i = missingAncestors.Count - 1; i >= 0; i--) {
			restorer.RestoreUserOwnershipIfSudo(missingAncestors[i]);
		}
	}

	public static void RestoreTreeOwnershipIfSudo(string rootDir, IFileOwnershipRestorer restorer, bool isUserScope) {
		if (!isUserScope || !Directory.Exists(rootDir)) {
			return;
		}

		restorer.RestoreUserOwnershipIfSudo(rootDir);
		foreach (var subDir in Directory.EnumerateDirectories(rootDir, "*", SearchOption.AllDirectories)) {
			restorer.RestoreUserOwnershipIfSudo(subDir);
		}

		foreach (var file in Directory.EnumerateFiles(rootDir, "*", SearchOption.AllDirectories)) {
			restorer.RestoreUserOwnershipIfSudo(file);
		}
	}
}

public sealed class NoOpFileOwnershipRestorer : IFileOwnershipRestorer {
	public static readonly NoOpFileOwnershipRestorer Instance = new();

	public void RestoreUserOwnershipIfSudo(string path) { }
}

public sealed partial class UnixSudoOwnershipRestorer : IFileOwnershipRestorer {
	public void RestoreUserOwnershipIfSudo(string path) {
		if (OperatingSystem.IsWindows()) {
			return;
		}

		if (GetEuid() != 0) {
			return;
		}

		var uidText = Environment.GetEnvironmentVariable("SUDO_UID");
		var gidText = Environment.GetEnvironmentVariable("SUDO_GID");
		if (string.IsNullOrWhiteSpace(uidText) || string.IsNullOrWhiteSpace(gidText)) {
			return;
		}

		if (!uint.TryParse(uidText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var uid)
			|| !uint.TryParse(gidText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var gid)) {
			return;
		}

		if (File.Exists(path) || Directory.Exists(path)) {
			_ = Chown(path, uid, gid);
		}
	}

	[LibraryImport("libc", EntryPoint = "geteuid")]
	[DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
	private static partial uint GetEuid();

	[LibraryImport("libc", EntryPoint = "chown", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
	private static partial int Chown(string path, uint owner, uint group);
}