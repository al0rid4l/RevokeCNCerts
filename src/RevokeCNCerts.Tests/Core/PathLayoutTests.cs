using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;

using Xunit;

namespace RevokeCNCerts.Tests.Core;

public sealed class PathLayoutTests {
	[Fact]
	public void ResolveWindowsSystemAndUserPaths() {
		var env = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase) {
			["ProgramData"] = @"C:\ProgramData",
			["LOCALAPPDATA"] = @"C:\Users\alice\AppData\Local"
		};

		var sys = PathLayout.Resolve(TargetScope.System, HostPlatformKind.Windows, env);
		Assert.Equal(@"C:\ProgramData\RevokeCNCerts\config.json", sys.ConfigFile);
		Assert.Equal(@"C:\ProgramData\RevokeCNCerts\state.json", sys.StateFile);
		Assert.Equal(@"C:\ProgramData\RevokeCNCerts\baseline", sys.BaselineDir);

		var user = PathLayout.Resolve(TargetScope.User, HostPlatformKind.Windows, env);
		Assert.Equal(@"C:\Users\alice\AppData\Local\RevokeCNCerts\config.json", user.ConfigFile);
		Assert.Equal(@"C:\Users\alice\AppData\Local\RevokeCNCerts\state.json", user.StateFile);
	}

	[Fact]
	public void ResolveLinuxSystemAndSudoUserPaths() {
		var env = new Dictionary<string, string?>(StringComparer.Ordinal) {
			["HOME"] = "/root",
			["SUDO_USER"] = "alice",
			["SUDO_UID"] = "1000",
			["SUDO_GID"] = "1000"
		};

		var sys = PathLayout.Resolve(TargetScope.System, HostPlatformKind.Linux, env);
		Assert.Equal("/etc/revokecncerts/config.json", sys.ConfigFile);
		Assert.Equal("/var/lib/revokecncerts/state.json", sys.StateFile);
		Assert.Equal("/var/lib/revokecncerts/baseline", sys.BaselineDir);

		var user = PathLayout.Resolve(
			TargetScope.User,
			HostPlatformKind.Linux,
			env,
			unixUserHomeResolver: static userName => string.Equals(userName, "alice", StringComparison.Ordinal) ? "/home/alice" : null);

		Assert.Equal("/home/alice/.config/revokecncerts/config.json", user.ConfigFile);
		Assert.Equal("/home/alice/.local/share/revokecncerts/state.json", user.StateFile);
		Assert.Equal("/home/alice/.local/share/revokecncerts/catalog", user.CatalogDir);
	}

	[Fact]
	public void ResolveMacOsSudoUserPathsUsesUsersHome() {
		var env = new Dictionary<string, string?>(StringComparer.Ordinal) {
			["HOME"] = "/var/root",
			["SUDO_USER"] = "bob"
		};

		var user = PathLayout.Resolve(TargetScope.User, HostPlatformKind.MacOs, env, unixUserHomeResolver: static _ => null);
		Assert.Equal("/Users/bob/.config/revokecncerts/config.json", user.ConfigFile);
		Assert.Equal("/Users/bob/.local/share/revokecncerts/state.json", user.StateFile);
	}
}