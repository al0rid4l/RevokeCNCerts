using System.Globalization;
using System.Text;
using System.Xml;
using System.Xml.Linq;

using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Engines.Process;

namespace RevokeCNCerts.Engines.Darwin;

public sealed class MacOsTrustEngine(IProcessRunner process) {
	private const string SecurityExe = "/usr/bin/security";
	private const string PlutilExe = "/usr/bin/plutil";
	private const string SystemKeychain = "/Library/Keychains/System.keychain";

	public string? ReadPlistAsXml(string plistPath) {
		if (!File.Exists(plistPath)) {
			return null;
		}

		var bytes = File.ReadAllBytes(plistPath);
		if (bytes.Length >= 6 && bytes.AsSpan(0, 6).SequenceEqual("bplist"u8)) {
			var res = process.Run(PlutilExe, ["-convert", "xml1", "-o", "-", plistPath]);
			if (res.ExitCode != 0) {
				throw new AdapterOperationException(
					$"macOS plutil failed converting binary plist '{plistPath}' (exit {res.ExitCode}): {res.StdErr.Trim()}");
			}

			return res.StdOut;
		}

		var span = bytes.AsSpan();
		if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF) {
			span = span[3..];
		}

		return Encoding.UTF8.GetString(span);
	}

	public static IReadOnlyList<string> ReadManagedPlistStringArray(string? plistXml, string keyName) {
		if (string.IsNullOrWhiteSpace(plistXml)) {
			return [];
		}

		var doc = LoadPlistXml(plistXml);
		var rootDict = doc.Root?.Element("dict");
		if (rootDict is null) {
			return [];
		}

		var arrayEl = FindDictValue(rootDict, keyName);
		if (arrayEl is null || !string.Equals(arrayEl.Name.LocalName, "array", StringComparison.Ordinal)) {
			return [];
		}

		var values = new List<string>();
		foreach (var item in arrayEl.Elements("string")) {
			if (!string.IsNullOrWhiteSpace(item.Value)) {
				values.Add(item.Value.Trim());
			}
		}

		return values;
	}

	public static string? RemoveManagedPlistKeyOrUpdate(
		string existingPlistXml,
		string keyName,
		IReadOnlyList<string> remainingValues) {
		if (remainingValues.Count > 0) {
			return MergeManagedPlist(existingPlistXml, keyName, remainingValues);
		}

		var doc = LoadPlistXml(existingPlistXml);
		var rootDict = doc.Root?.Element("dict");
		if (rootDict is null) {
			return null;
		}

		var existingKey = FindDictKeyElement(rootDict, keyName);
		if (existingKey is not null) {
			var nextValue = existingKey.ElementsAfterSelf().FirstOrDefault();
			nextValue?.Remove();
			existingKey.Remove();
		}

		return !rootDict.Elements().Any() ? null : doc.ToString(SaveOptions.None) + "\n";
	}

	public IReadOnlySet<string> ListDeniedCertHashes() {
		var tmpPlist = Path.Combine(Path.GetTempPath(), "revokecncerts_trust_" + Guid.NewGuid().ToString("N") + ".plist");
		try {
			var res = process.Run(SecurityExe, ["trust-settings-export", "-d", tmpPlist]);
			if (res.ExitCode != 0 || !File.Exists(tmpPlist)) {
				return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
			}

			var xml = File.ReadAllText(tmpPlist);
			return ParseDeniedCertHashesFromTrustSettingsPlist(xml);
		}
		finally {
			if (File.Exists(tmpPlist)) {
				File.Delete(tmpPlist);
			}
		}
	}

	public void AddDeniedCertificate(byte[] rawDer) {
		var tmpCer = Path.Combine(Path.GetTempPath(), "revokecncerts_add_" + Guid.NewGuid().ToString("N") + ".cer");
		try {
			File.WriteAllBytes(tmpCer, rawDer);
			var res = process.Run(SecurityExe, ["add-trusted-cert", "-d", "-r", "deny", "-k", SystemKeychain, tmpCer]);
			if (res.ExitCode != 0) {
				throw new AdapterOperationException(
					$"macOS security add-trusted-cert failed (exit {res.ExitCode}): {res.StdErr.Trim()}");
			}
		}
		finally {
			if (File.Exists(tmpCer)) {
				File.Delete(tmpCer);
			}
		}
	}

	public void RemoveDeniedCertificate(byte[] rawDer) {
		var tmpCer = Path.Combine(Path.GetTempPath(), "revokecncerts_rm_" + Guid.NewGuid().ToString("N") + ".cer");
		try {
			File.WriteAllBytes(tmpCer, rawDer);
			var res = process.Run(SecurityExe, ["remove-trusted-cert", "-d", tmpCer]);
			if (res.ExitCode != 0) {
				var errText = res.StdErr.Trim();
				if (errText.Contains("could not be found", StringComparison.OrdinalIgnoreCase)
					|| errText.Contains("errSecItemNotFound", StringComparison.OrdinalIgnoreCase)) {
					return;
				}

				throw new AdapterOperationException(
					$"macOS security remove-trusted-cert failed (exit {res.ExitCode}): {errText}");
			}
		}
		finally {
			if (File.Exists(tmpCer)) {
				File.Delete(tmpCer);
			}
		}
	}

	public static IReadOnlySet<string> ParseDeniedCertHashesFromTrustSettingsPlist(string plistXml) {
		var denied = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		if (string.IsNullOrWhiteSpace(plistXml)) {
			return denied;
		}

		var doc = LoadPlistXml(plistXml);
		var rootDict = doc.Root?.Element("dict");
		if (rootDict is null) {
			return denied;
		}

		var trustList = FindDictValue(rootDict, "trustList");
		if (trustList is null || !string.Equals(trustList.Name.LocalName, "dict", StringComparison.Ordinal)) {
			return denied;
		}

		var children = trustList.Elements().ToList();
		for (var i = 0; i + 1 < children.Count; i += 2) {
			if (!string.Equals(children[i].Name.LocalName, "key", StringComparison.Ordinal)) {
				continue;
			}

			var certHash = children[i].Value.Trim();
			var entryDict = children[i + 1];
			if (!string.Equals(entryDict.Name.LocalName, "dict", StringComparison.Ordinal)) {
				continue;
			}

			var settingsArray = FindDictValue(entryDict, "trustSettings");
			if (settingsArray is null || !string.Equals(settingsArray.Name.LocalName, "array", StringComparison.Ordinal)) {
				continue;
			}

			foreach (var settingDict in settingsArray.Elements("dict")) {
				var resultEl = FindDictValue(settingDict, "kSecTrustSettingsResult");
				if (resultEl is not null
					&& int.TryParse(resultEl.Value.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var code)
					&& code == 3) {
					denied.Add(certHash);
					break;
				}
			}
		}

		return denied;
	}

	public static string MergeManagedPlist(
		string? existingPlistXml,
		string keyName,
		IReadOnlyList<string> stringArrayValues) {
		XDocument doc;
		if (!string.IsNullOrWhiteSpace(existingPlistXml)) {
			doc = LoadPlistXml(existingPlistXml);
		}
		else {
			doc = new XDocument(
				new XDeclaration("1.0", "UTF-8", null),
				new XElement("plist", new XAttribute("version", "1.0"), new XElement("dict")));
		}

		var root = doc.Root ?? throw new InvalidOperationException("Invalid plist document.");
		var rootDict = root.Element("dict");
		if (rootDict is null) {
			rootDict = new XElement("dict");
			root.Add(rootDict);
		}

		var newArray = new XElement("array");
		foreach (var value in stringArrayValues) {
			newArray.Add(new XElement("string", value));
		}

		var existingKey = FindDictKeyElement(rootDict, keyName);
		if (existingKey is not null) {
			var nextValue = existingKey.ElementsAfterSelf().FirstOrDefault();
			if (nextValue is not null) {
				nextValue.ReplaceWith(newArray);
			}
			else {
				existingKey.AddAfterSelf(newArray);
			}
		}
		else {
			rootDict.Add(new XElement("key", keyName));
			rootDict.Add(newArray);
		}

		return doc.ToString(SaveOptions.None) + "\n";
	}

	private static XDocument LoadPlistXml(string xml) {
		try {
			var settings = new XmlReaderSettings {
				DtdProcessing = DtdProcessing.Ignore,
				XmlResolver = null
			};
			using var sr = new StringReader(xml);
			using var reader = XmlReader.Create(sr, settings);
			return XDocument.Load(reader);
		}
		catch (XmlException ex) {
			throw new AdapterOperationException($"Invalid macOS plist XML: {ex.Message}");
		}
	}

	private static XElement? FindDictKeyElement(XElement dict, string keyName) {
		var children = dict.Elements().ToList();
		for (var i = 0; i < children.Count; i += 2) {
			if (string.Equals(children[i].Name.LocalName, "key", StringComparison.Ordinal)
				&& string.Equals(children[i].Value, keyName, StringComparison.Ordinal)) {
				return children[i];
			}
		}

		return null;
	}

	private static XElement? FindDictValue(XElement dict, string keyName) {
		var children = dict.Elements().ToList();
		for (var i = 0; i + 1 < children.Count; i += 2) {
			if (string.Equals(children[i].Name.LocalName, "key", StringComparison.Ordinal)
				&& string.Equals(children[i].Value, keyName, StringComparison.Ordinal)) {
				return children[i + 1];
			}
		}

		return null;
	}
}