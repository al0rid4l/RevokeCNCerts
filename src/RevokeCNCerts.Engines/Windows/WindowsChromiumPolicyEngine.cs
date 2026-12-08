using System.Globalization;
using System.Runtime.Versioning;

using Microsoft.Win32;

namespace RevokeCNCerts.Engines.Windows;

public interface IWindowsChromiumPolicyStore {
	IReadOnlyList<string> ReadDistrustedBase64Der(string registrySubKey);
	void WriteDistrustedBase64Der(string registrySubKey, IReadOnlyList<string> base64DerList);
	void ClearDistrustedPolicy(string registrySubKey);
}

[SupportedOSPlatform("windows")]
public sealed class NativeWindowsChromiumPolicyStore : IWindowsChromiumPolicyStore {
	private const string PolicyListSubKeyName = "CADistrustedCertificates";

	public IReadOnlyList<string> ReadDistrustedBase64Der(string registrySubKey) {
		var result = new List<string>();
		using var key = Registry.LocalMachine.OpenSubKey(registrySubKey + "\\" + PolicyListSubKeyName, writable: false);
		if (key is null) {
			return result;
		}

		foreach (var valueName in key.GetValueNames()) {
			if (key.GetValue(valueName) is string s && !string.IsNullOrWhiteSpace(s)) {
				result.Add(s);
			}
		}

		return result;
	}

	public void WriteDistrustedBase64Der(string registrySubKey, IReadOnlyList<string> base64DerList) {
		ClearDistrustedPolicy(registrySubKey);
		if (base64DerList.Count == 0) {
			return;
		}

		using var key = Registry.LocalMachine.CreateSubKey(registrySubKey + "\\" + PolicyListSubKeyName, writable: true);
		for (var i = 0; i < base64DerList.Count; i++) {
			key.SetValue((i + 1).ToString(CultureInfo.InvariantCulture), base64DerList[i], RegistryValueKind.String);
		}
	}

	public void ClearDistrustedPolicy(string registrySubKey) {
		using var parent = Registry.LocalMachine.OpenSubKey(registrySubKey, writable: true);
		parent?.DeleteSubKeyTree(PolicyListSubKeyName, throwOnMissingSubKey: false);
	}
}