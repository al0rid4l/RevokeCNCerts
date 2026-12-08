using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

using Microsoft.Win32;

using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;

namespace RevokeCNCerts.Engines.EnvVars;

[SupportedOSPlatform("windows")]
public sealed partial class WindowsEnvironmentStore : IEnvironmentStore {
	private const string UserSubKey = "Environment";
	private const string SystemSubKey = @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
	private const uint WmSettingChange = 0x001A;
	private const uint SmtoAbortIfHung = 0x0002;

	public string? GetValue(string name, TargetScope scope) {
		using var key = OpenKey(scope, writable: false);
		return key?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string s ? s : null;
	}

	public void SetValue(string name, string value, TargetScope scope) {
		using var key = OpenKey(scope, writable: true)
			?? throw new AdapterOperationException($"Cannot open Windows environment registry key for scope {scope}.");
		var kind = RegistryValueKind.String;
		if (key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not null
			&& key.GetValueKind(name) == RegistryValueKind.ExpandString) {
			kind = RegistryValueKind.ExpandString;
		}

		key.SetValue(name, value, kind);
		BroadcastEnvironmentChange();
	}

	public void RemoveValue(string name, TargetScope scope) {
		using var key = OpenKey(scope, writable: true);
		if (key is null) {
			return;
		}

		if (key.GetValue(name) is not null) {
			key.DeleteValue(name, throwOnMissingValue: false);
			BroadcastEnvironmentChange();
		}
	}

	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	private static RegistryKey? OpenKey(TargetScope scope, bool writable) =>
		scope == TargetScope.User
			? Registry.CurrentUser.OpenSubKey(UserSubKey, writable)
			: Registry.LocalMachine.OpenSubKey(SystemSubKey, writable);

	private static void BroadcastEnvironmentChange() {
		_ = SendMessageTimeoutW(
			new IntPtr(0xFFFF),
			WmSettingChange,
			UIntPtr.Zero,
			"Environment",
			SmtoAbortIfHung,
			1000,
			out _);
	}

	[LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
	[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
	private static partial IntPtr SendMessageTimeoutW(
		IntPtr hWnd,
		uint msg,
		UIntPtr wParam,
		string lParam,
		uint fuFlags,
		uint uTimeout,
		out UIntPtr lpdwResult);
}
