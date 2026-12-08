using System.Text;
using System.Text.Json;

using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Serialization;

namespace RevokeCNCerts.Core.Storage;

public sealed class ConfigStore(IFileOwnershipRestorer ownershipRestorer) {
	private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

	public static UserConfig LoadOrDefault(string path) {
		if (!File.Exists(path)) {
			return UserConfig.Default;
		}

		ReadOnlySpan<byte> bytes = File.ReadAllBytes(path);
		if (bytes.StartsWith("\xEF\xBB\xBF"u8)) {
			bytes = bytes[3..];
		}

		return JsonSerializer.Deserialize(bytes, CoreJsonContext.Default.UserConfig) ?? UserConfig.Default;
	}

	public void Save(string path, UserConfig config, bool isUserScope = false) {
		var dir = Path.GetDirectoryName(path);
		if (!string.IsNullOrEmpty(dir)) {
			Directory.CreateDirectory(dir);
			if (isUserScope) {
				ownershipRestorer.RestoreUserOwnershipIfSudo(dir);
			}
		}

		var json = JsonSerializer.Serialize(config, CoreJsonContext.Default.UserConfig);
		var tmpPath = path + ".tmp." + Guid.NewGuid().ToString("N");
		File.WriteAllText(tmpPath, json + "\n", Utf8NoBom);
		File.Move(tmpPath, path, overwrite: true);

		if (isUserScope) {
			ownershipRestorer.RestoreUserOwnershipIfSudo(path);
		}
	}

	public static AllowlistConfig MergeAllowlists(AllowlistConfig systemAllowlist, AllowlistConfig userAllowlist) {
		var shaSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		var shaList = new List<string>();
		foreach (var sha in systemAllowlist.Sha256) {
			if (shaSeen.Add(sha)) {
				shaList.Add(sha);
			}
		}

		foreach (var sha in userAllowlist.Sha256) {
			if (shaSeen.Add(sha)) {
				shaList.Add(sha);
			}
		}

		var orgSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		var orgList = new List<string>();
		foreach (var org in systemAllowlist.Orgs) {
			if (orgSeen.Add(org)) {
				orgList.Add(org);
			}
		}

		foreach (var org in userAllowlist.Orgs) {
			if (orgSeen.Add(org)) {
				orgList.Add(org);
			}
		}

		return new AllowlistConfig(shaList, orgList);
	}
}