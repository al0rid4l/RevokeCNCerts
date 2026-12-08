using System.Text;
using System.Xml.Linq;

using Cysharp.Text;

using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Process;

namespace RevokeCNCerts.Engines.Schedule;

public sealed class NativeScheduleEngine(
	IProcessRunner process,
	IFileOwnershipRestorer ownershipRestorer,
	string? platformOverride = null,
	string? rootDirOverride = null,
	string? userHomeOverride = null) : IScheduleEngine {
	private const string WindowsTaskName = "RevokeCNCertsSync";
	private const string SystemdServiceName = "revokecncerts-sync.service";
	private const string SystemdTimerName = "revokecncerts-sync.timer";
	private const string LaunchdLabel = "com.revokecncerts.sync";
	private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

	private readonly string _platform = platformOverride ?? PathLayout.GetCurrentPlatformKey();
	private readonly string _rootDir = rootDirOverride ?? "/";

	public ScheduleStatus Install(string executablePath, TargetScope scope) {
		if (IsNixOs()) {
			return NixOsStatus();
		}

		return _platform switch {
			"windows" => InstallWindows(executablePath, scope),
			"macos" => InstallMacOs(executablePath, scope),
			_ => InstallLinuxSystemd(executablePath, scope)
		};
	}

	public ScheduleStatus Remove(TargetScope scope) {
		if (IsNixOs()) {
			return NixOsStatus();
		}

		return _platform switch {
			"windows" => RemoveWindows(),
			"macos" => RemoveMacOs(scope),
			_ => RemoveLinuxSystemd(scope)
		};
	}

	public ScheduleStatus GetStatus(TargetScope scope) {
		if (IsNixOs()) {
			return NixOsStatus();
		}

		return _platform switch {
			"windows" => GetWindowsStatus(),
			"macos" => GetMacOsStatus(scope),
			_ => GetLinuxSystemdStatus(scope)
		};
	}

	private bool IsNixOs() =>
		string.Equals(_platform, "linux", StringComparison.OrdinalIgnoreCase)
		&& File.Exists(Path.Combine(_rootDir, "etc", "NIXOS"));

	private static ScheduleStatus NixOsStatus() =>
		new(false, "nixos-declarative", "NixOS uses declarative modules instead of a scheduled timer. Import revokecncerts.nix and run `sudo nixos-rebuild switch`.");

	private ScheduleStatus InstallWindows(string executablePath, TargetScope scope) {
		var command = $"\"{executablePath}\" sync --quiet";
		var args = new List<string> {
			"/Create", "/F",
			"/TN", WindowsTaskName,
			"/SC", "WEEKLY",
			"/D", "SUN",
			"/ST", "03:00",
			"/TR", command
		};

		if (scope != TargetScope.User) {
			args.Add("/RL");
			args.Add("HIGHEST");
		}

		var res = process.Run("schtasks.exe", args);
		if (res.ExitCode != 0) {
			throw new AdapterOperationException($"Failed to create Windows scheduled task (exit {res.ExitCode}): {res.StdErr.Trim()}");
		}

		return new ScheduleStatus(true, "windows-schtasks", $"Scheduled weekly task '{WindowsTaskName}' executing `{command}`.");
	}

	private ScheduleStatus RemoveWindows() {
		var res = process.Run("schtasks.exe", ["/Delete", "/TN", WindowsTaskName, "/F"]);
		if (res.ExitCode != 0) {
			return new ScheduleStatus(false, "windows-schtasks", "Task not present or already removed.");
		}

		return new ScheduleStatus(false, "windows-schtasks", $"Removed scheduled task '{WindowsTaskName}'.");
	}

	private ScheduleStatus GetWindowsStatus() {
		var res = process.Run("schtasks.exe", ["/Query", "/TN", WindowsTaskName]);
		return new ScheduleStatus(
			res.ExitCode == 0,
			"windows-schtasks",
			res.ExitCode == 0 ? $"Task '{WindowsTaskName}' is registered." : $"Task '{WindowsTaskName}' is not registered.");
	}

	private ScheduleStatus InstallLinuxSystemd(string executablePath, TargetScope scope) {
		var isUser = scope == TargetScope.User;
		var unitDir = ResolveSystemdDir(isUser);
		FileOwnershipHelper.EnsureUserDirectoryOwned(unitDir, ownershipRestorer, isUser);

		var servicePath = Path.Combine(unitDir, SystemdServiceName);
		var timerPath = Path.Combine(unitDir, SystemdTimerName);

		using var svc = ZString.CreateStringBuilder();
		svc.Append("[Unit]\n");
		svc.Append("Description=RevokeCNCerts offline certificate trust reconciliation\n\n");
		svc.Append("[Service]\n");
		svc.Append("Type=oneshot\n");
		svc.Append("ExecStart=\"");
		svc.Append(executablePath);
		svc.Append("\" sync --quiet\n");

		using var tmr = ZString.CreateStringBuilder();
		tmr.Append("[Unit]\n");
		tmr.Append("Description=Weekly RevokeCNCerts offline reconciliation timer\n\n");
		tmr.Append("[Timer]\n");
		tmr.Append("OnCalendar=weekly\n");
		tmr.Append("Persistent=true\n\n");
		tmr.Append("[Install]\n");
		tmr.Append("WantedBy=timers.target\n");

		WriteFileAtomic(servicePath, svc.ToString(), isUser);
		WriteFileAtomic(timerPath, tmr.ToString(), isUser);

		RunSystemctl(isUser, "daemon-reload");
		var enableRes = RunSystemctl(isUser, "enable", "--now", SystemdTimerName);
		if (enableRes.ExitCode != 0) {
			throw new AdapterOperationException($"Failed to enable systemd timer (exit {enableRes.ExitCode}): {enableRes.StdErr.Trim()}");
		}

		return new ScheduleStatus(true, "linux-systemd", $"Installed systemd timer at '{timerPath}'.");
	}

	private ScheduleStatus RemoveLinuxSystemd(TargetScope scope) {
		if (scope == TargetScope.All) {
			_ = RemoveLinuxSystemdSingle(isUser: false);
			_ = RemoveLinuxSystemdSingle(isUser: true);
			return new ScheduleStatus(false, "linux-systemd", "Removed system and user systemd sync services and timers.");
		}

		return RemoveLinuxSystemdSingle(scope == TargetScope.User);
	}

	private ScheduleStatus RemoveLinuxSystemdSingle(bool isUser) {
		var unitDir = ResolveSystemdDir(isUser);
		var servicePath = Path.Combine(unitDir, SystemdServiceName);
		var timerPath = Path.Combine(unitDir, SystemdTimerName);

		if (File.Exists(timerPath) || File.Exists(servicePath)) {
			_ = RunSystemctl(isUser, "disable", "--now", SystemdTimerName);
			if (File.Exists(timerPath)) {
				File.Delete(timerPath);
			}

			if (File.Exists(servicePath)) {
				File.Delete(servicePath);
			}

			_ = RunSystemctl(isUser, "daemon-reload");
		}

		return new ScheduleStatus(false, "linux-systemd", "Removed systemd sync service and timer.");
	}

	private ScheduleStatus GetLinuxSystemdStatus(TargetScope scope) {
		var isUser = scope == TargetScope.User;
		var unitDir = ResolveSystemdDir(isUser);
		var timerPath = Path.Combine(unitDir, SystemdTimerName);
		if (!File.Exists(timerPath)) {
			return new ScheduleStatus(false, "linux-systemd", "Systemd timer unit is not installed.");
		}

		var res = RunSystemctl(isUser, "is-enabled", SystemdTimerName);
		var installed = res.ExitCode == 0;
		return new ScheduleStatus(installed, "linux-systemd", installed ? $"Timer active at '{timerPath}'." : $"Timer unit present at '{timerPath}' but not enabled.");
	}

	private ScheduleStatus InstallMacOs(string executablePath, TargetScope scope) {
		var isUser = scope == TargetScope.User;
		var plistPath = ResolveLaunchdPlistPath(isUser);
		var dir = Path.GetDirectoryName(plistPath);
		if (!string.IsNullOrEmpty(dir)) {
			FileOwnershipHelper.EnsureUserDirectoryOwned(dir, ownershipRestorer, isUser);
		}

		var doc = new XDocument(
			new XDeclaration("1.0", "UTF-8", null),
			new XElement("plist", new XAttribute("version", "1.0"),
				new XElement("dict",
					new XElement("key", "Label"),
					new XElement("string", LaunchdLabel),
					new XElement("key", "ProgramArguments"),
					new XElement("array",
						new XElement("string", executablePath),
						new XElement("string", "sync"),
						new XElement("string", "--quiet")),
					new XElement("key", "StartCalendarInterval"),
					new XElement("dict",
						new XElement("key", "Weekday"),
						new XElement("integer", 0),
						new XElement("key", "Hour"),
						new XElement("integer", 3),
						new XElement("key", "Minute"),
						new XElement("integer", 0)))));

		WriteFileAtomic(plistPath, doc.ToString(SaveOptions.None) + "\n", isUser);
		var res = RunLaunchctl(isUser, "load", "-w", plistPath);
		if (res.ExitCode != 0) {
			throw new AdapterOperationException($"Failed to load launchd plist (exit {res.ExitCode}): {res.StdErr.Trim()}");
		}

		return new ScheduleStatus(true, "macos-launchd", $"Installed launchd job at '{plistPath}'.");
	}

	private ScheduleStatus RemoveMacOs(TargetScope scope) {
		if (scope == TargetScope.All) {
			_ = RemoveMacOsSingle(isUser: false);
			_ = RemoveMacOsSingle(isUser: true);
			return new ScheduleStatus(false, "macos-launchd", "Removed system and user launchd sync jobs.");
		}

		return RemoveMacOsSingle(scope == TargetScope.User);
	}

	private ScheduleStatus RemoveMacOsSingle(bool isUser) {
		var plistPath = ResolveLaunchdPlistPath(isUser);
		if (File.Exists(plistPath)) {
			_ = RunLaunchctl(isUser, "unload", "-w", plistPath);
			File.Delete(plistPath);
		}

		return new ScheduleStatus(false, "macos-launchd", "Removed launchd sync job.");
	}

	private ScheduleStatus GetMacOsStatus(TargetScope scope) {
		var isUser = scope == TargetScope.User;
		var plistPath = ResolveLaunchdPlistPath(isUser);
		var exists = File.Exists(plistPath);
		return new ScheduleStatus(exists, "macos-launchd", exists ? $"Launchd plist installed at '{plistPath}'." : "Launchd plist not installed.");
	}

	private ProcessResult RunSystemctl(bool isUser, params string[] args) {
		if (isUser) {
			var sudoUser = Environment.GetEnvironmentVariable("SUDO_USER");
			var sudoUid = Environment.GetEnvironmentVariable("SUDO_UID");
			if (!OperatingSystem.IsWindows()
				&& Environment.IsPrivilegedProcess
				&& !string.IsNullOrWhiteSpace(sudoUser)
				&& !string.Equals(sudoUser, "root", StringComparison.Ordinal)
				&& !string.IsNullOrWhiteSpace(sudoUid)) {
				var wrapped = new List<string> {
					"-u", sudoUser, "--", "env", $"XDG_RUNTIME_DIR=/run/user/{sudoUid}", "systemctl", "--user"
				};
				wrapped.AddRange(args);
				return process.Run("runuser", wrapped);
			}
		}

		var fullArgs = isUser ? ["--user", .. args] : args;
		return process.Run("systemctl", fullArgs);
	}

	private ProcessResult RunLaunchctl(bool isUser, params string[] args) {
		if (isUser) {
			var sudoUid = Environment.GetEnvironmentVariable("SUDO_UID");
			if (!OperatingSystem.IsWindows()
				&& Environment.IsPrivilegedProcess
				&& !string.IsNullOrWhiteSpace(sudoUid)) {
				var wrapped = new List<string> { "asuser", sudoUid, "launchctl" };
				wrapped.AddRange(args);
				return process.Run("launchctl", wrapped);
			}
		}

		return process.Run("launchctl", args);
	}

	private string ResolveSystemdDir(bool isUser) {
		if (isUser) {
			var home = userHomeOverride ?? PathLayout.ResolveUserHome(HostPlatformKind.Linux);
			return Path.Combine(home, ".config", "systemd", "user");
		}

		return Path.Combine(_rootDir, "etc", "systemd", "system");
	}

	private string ResolveLaunchdPlistPath(bool isUser) {
		if (isUser) {
			var home = userHomeOverride ?? PathLayout.ResolveUserHome(HostPlatformKind.MacOs);
			return Path.Combine(home, "Library", "LaunchAgents", LaunchdLabel + ".plist");
		}

		return Path.Combine(_rootDir, "Library", "LaunchDaemons", LaunchdLabel + ".plist");
	}

	private void WriteFileAtomic(string path, string content, bool isUser) {
		var tmpPath = path + ".tmp." + Guid.NewGuid().ToString("N");
		File.WriteAllText(tmpPath, content, Utf8NoBom);
		File.Move(tmpPath, path, overwrite: true);
		if (isUser) {
			ownershipRestorer.RestoreUserOwnershipIfSudo(path);
		}
	}
}