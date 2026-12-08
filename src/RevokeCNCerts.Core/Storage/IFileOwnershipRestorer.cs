using System.Globalization;
using System.Runtime.InteropServices;

namespace RevokeCNCerts.Core.Storage;

public interface IFileOwnershipRestorer {
	void RestoreUserOwnershipIfSudo(string path);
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