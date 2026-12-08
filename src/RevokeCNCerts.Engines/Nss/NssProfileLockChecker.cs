using System.Globalization;

namespace RevokeCNCerts.Engines.Nss;

public interface INssProfileLockChecker {
	bool IsProfileLocked(string profileDir);
}

public sealed class DefaultNssProfileLockChecker : INssProfileLockChecker {
	public static readonly DefaultNssProfileLockChecker Instance = new();

	public bool IsProfileLocked(string profileDir) {
		if (!Directory.Exists(profileDir)) {
			return false;
		}

		if (OperatingSystem.IsWindows()) {
			return IsWindowsLockActive(Path.Combine(profileDir, "parent.lock"));
		}

		return IsUnixLockSymlinkActive(Path.Combine(profileDir, "lock"))
			|| IsUnixLockSymlinkActive(Path.Combine(profileDir, ".parentlock"));
	}

	private static bool IsWindowsLockActive(string lockFilePath) {
		if (!File.Exists(lockFilePath)) {
			return false;
		}

		try {
			using var fs = new FileStream(lockFilePath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
			return false;
		}
		catch (IOException) {
			return true;
		}
		catch (UnauthorizedAccessException) {
			return true;
		}
	}

	private static bool IsUnixLockSymlinkActive(string lockPath) {
		try {
			var info = new FileInfo(lockPath);
			if (!info.Exists && info.LinkTarget is null) {
				return false;
			}

			var target = info.LinkTarget;
			if (string.IsNullOrWhiteSpace(target)) {
				return false;
			}

			var plusIdx = target.IndexOf(":+", StringComparison.Ordinal);
			if (plusIdx < 0) {
				return false;
			}

			var pidText = target[(plusIdx + 2)..];
			if (!int.TryParse(pidText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var pid) || pid <= 0) {
				return false;
			}

			if (OperatingSystem.IsLinux()) {
				return Directory.Exists("/proc/" + pid.ToString(CultureInfo.InvariantCulture));
			}

			try {
				using var proc = System.Diagnostics.Process.GetProcessById(pid);
				return !proc.HasExited;
			}
			catch (ArgumentException) {
				return false;
			}
		}
		catch (IOException) {
			return false;
		}
	}
}