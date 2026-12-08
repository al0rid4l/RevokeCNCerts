using System.Text;
using System.Text.Json;

using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Serialization;

namespace RevokeCNCerts.Core.Storage;

public sealed class StateLedgerStore(IFileOwnershipRestorer ownershipRestorer) {
	private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

	public static OwnedLedger LoadOrEmpty(string path) {
		if (!File.Exists(path)) {
			return OwnedLedger.Empty;
		}

		ReadOnlySpan<byte> bytes = File.ReadAllBytes(path);
		if (bytes.StartsWith("\xEF\xBB\xBF"u8)) {
			bytes = bytes[3..];
		}

		return JsonSerializer.Deserialize(bytes, CoreJsonContext.Default.OwnedLedger) ?? OwnedLedger.Empty;
	}

	public void Save(string path, OwnedLedger ledger, bool isUserScope = false) {
		var dir = Path.GetDirectoryName(path);
		if (!string.IsNullOrEmpty(dir)) {
			Directory.CreateDirectory(dir);
			if (isUserScope) {
				ownershipRestorer.RestoreUserOwnershipIfSudo(dir);
			}
		}

		var json = JsonSerializer.Serialize(ledger, CoreJsonContext.Default.OwnedLedger);
		var tmpPath = path + ".tmp." + Guid.NewGuid().ToString("N");
		File.WriteAllText(tmpPath, json + "\n", Utf8NoBom);
		File.Move(tmpPath, path, overwrite: true);

		if (isUserScope) {
			ownershipRestorer.RestoreUserOwnershipIfSudo(path);
		}
	}
}