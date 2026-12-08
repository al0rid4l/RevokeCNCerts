using System.Text;

using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Engines.Schedule;

using Xunit;

namespace RevokeCNCerts.Tests.Engines;

public sealed class NativeScheduleEngineTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_SchedTests_" + Guid.NewGuid().ToString("N"));

	public NativeScheduleEngineTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void WindowsSchedulerCreatesQueriesAndDeletesScheduledTask() {
		var runner = new FakeProcessRunner();
		var engine = new NativeScheduleEngine(runner, NoOpFileOwnershipRestorer.Instance, platformOverride: "windows");

		var installed = engine.Install(@"C:\Tools\revokecncerts.exe", TargetScope.System);
		Assert.True(installed.Installed);
		Assert.Equal("windows-schtasks", installed.Backend);
		Assert.Contains(runner.Calls, static c =>
			string.Equals(c.FileName, "schtasks.exe", StringComparison.OrdinalIgnoreCase)
			&& c.Args.Contains("/Create")
			&& c.Args.Contains("RevokeCNCertsSync")
			&& c.Args.Any(static a => a.Contains("sync --quiet", StringComparison.Ordinal)));

		var status = engine.GetStatus(TargetScope.System);
		Assert.True(status.Installed);

		var removed = engine.Remove(TargetScope.System);
		Assert.False(removed.Installed);
		Assert.Contains(runner.Calls, static c => c.Args.Contains("/Delete") && c.Args.Contains("RevokeCNCertsSync"));
	}

	[Fact]
	public void LinuxSystemdSchedulerWritesUnitsAndInvokesSystemctl() {
		var rootFs = Path.Combine(_tempRoot, "linux");
		Directory.CreateDirectory(Path.Combine(rootFs, "etc", "systemd", "system"));
		var runner = new FakeProcessRunner();
		var engine = new NativeScheduleEngine(runner, NoOpFileOwnershipRestorer.Instance, platformOverride: "linux", rootDirOverride: rootFs);

		var installed = engine.Install("/usr/local/bin/revokecncerts", TargetScope.System);
		Assert.True(installed.Installed);
		Assert.Equal("linux-systemd", installed.Backend);

		var serviceFile = Path.Combine(rootFs, "etc", "systemd", "system", "revokecncerts-sync.service");
		var timerFile = Path.Combine(rootFs, "etc", "systemd", "system", "revokecncerts-sync.timer");
		Assert.True(File.Exists(serviceFile));
		Assert.True(File.Exists(timerFile));

		var svcText = File.ReadAllText(serviceFile, Encoding.UTF8);
		var tmrText = File.ReadAllText(timerFile, Encoding.UTF8);
		Assert.Contains("Type=oneshot", svcText, StringComparison.Ordinal);
		Assert.Contains("sync --quiet", svcText, StringComparison.Ordinal);
		Assert.Contains("OnCalendar=weekly", tmrText, StringComparison.Ordinal);
		Assert.Contains("Persistent=true", tmrText, StringComparison.Ordinal);
		Assert.Contains(runner.Calls, static c => string.Equals(c.FileName, "systemctl", StringComparison.Ordinal) && c.Args.Contains("daemon-reload"));
		Assert.Contains(runner.Calls, static c => string.Equals(c.FileName, "systemctl", StringComparison.Ordinal) && c.Args.Contains("enable"));

		var removed = engine.Remove(TargetScope.System);
		Assert.False(removed.Installed);
		Assert.False(File.Exists(serviceFile));
		Assert.False(File.Exists(timerFile));
	}

	[Fact]
	public void MacOsLaunchdSchedulerWritesPlistAndInvokesLaunchctl() {
		var rootFs = Path.Combine(_tempRoot, "macos");
		Directory.CreateDirectory(Path.Combine(rootFs, "Library", "LaunchDaemons"));
		var runner = new FakeProcessRunner();
		var engine = new NativeScheduleEngine(runner, NoOpFileOwnershipRestorer.Instance, platformOverride: "macos", rootDirOverride: rootFs);

		var installed = engine.Install("/usr/local/bin/revokecncerts", TargetScope.System);
		Assert.True(installed.Installed);
		Assert.Equal("macos-launchd", installed.Backend);

		var plistFile = Path.Combine(rootFs, "Library", "LaunchDaemons", "com.revokecncerts.sync.plist");
		Assert.True(File.Exists(plistFile));
		var plistText = File.ReadAllText(plistFile, Encoding.UTF8);
		Assert.Contains("StartCalendarInterval", plistText, StringComparison.Ordinal);
		Assert.Contains("com.revokecncerts.sync", plistText, StringComparison.Ordinal);
		Assert.Contains(runner.Calls, static c => string.Equals(c.FileName, "launchctl", StringComparison.Ordinal) && c.Args.Contains("load"));

		var removed = engine.Remove(TargetScope.System);
		Assert.False(removed.Installed);
		Assert.False(File.Exists(plistFile));
		Assert.Contains(runner.Calls, static c => string.Equals(c.FileName, "launchctl", StringComparison.Ordinal) && c.Args.Contains("unload"));
	}

	[Fact]
	public void NixOsReturnsDeclarativeGuidanceWithoutInstallingTimer() {
		var rootFs = Path.Combine(_tempRoot, "nixos");
		Directory.CreateDirectory(Path.Combine(rootFs, "etc"));
		File.WriteAllText(Path.Combine(rootFs, "etc", "NIXOS"), "");
		var runner = new FakeProcessRunner();
		var engine = new NativeScheduleEngine(runner, NoOpFileOwnershipRestorer.Instance, platformOverride: "linux", rootDirOverride: rootFs);

		var status = engine.Install("/run/current-system/sw/bin/revokecncerts", TargetScope.System);
		Assert.False(status.Installed);
		Assert.Equal("nixos-declarative", status.Backend);
		Assert.Contains("nixos-rebuild", status.Details ?? "", StringComparison.OrdinalIgnoreCase);
		Assert.Empty(runner.Calls);
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed class FakeProcessRunner : IProcessRunner {
		public List<(string FileName, IReadOnlyList<string> Args)> Calls { get; } = [];

		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) {
			Calls.Add((fileName, args));
			return new ProcessResult(0, "enabled\n", "");
		}
	}
}