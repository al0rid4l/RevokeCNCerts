using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;

internal sealed record ParsedCcadbCert(
	string Pem,
	LoadedCertificate Cert,
	IReadOnlyList<string> Countries) {
	public bool IsSelfSigned => string.Equals(Cert.Subject, Cert.Issuer, StringComparison.Ordinal);
}

internal sealed record ManualCatalogEntry(
	[property: JsonPropertyName("id")] string Id,
	[property: JsonPropertyName("name")] string Name,
	[property: JsonPropertyName("org")] string Org,
	[property: JsonPropertyName("pem_file")] string PemFile,
	[property: JsonPropertyName("region")] CertRegion Region,
	[property: JsonPropertyName("category")] CertCategory Category,
	[property: JsonPropertyName("severity")] CertSeverity Severity = CertSeverity.Medium,
	[property: JsonPropertyName("tier")] CodeSigningTier? Tier = null,
	[property: JsonPropertyName("platforms")] IReadOnlyList<string>? Platforms = null,
	[property: JsonPropertyName("source")] string? Source = null,
	[property: JsonPropertyName("notes")] string? Notes = null);

[JsonSourceGenerationOptions(
	PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
	WriteIndented = true,
	UseStringEnumConverter = true)]
[JsonSerializable(typeof(List<ManualCatalogEntry>))]
internal sealed partial class ToolsJsonContext : JsonSerializerContext;

internal static class CcadbRules {
	private const string CountryOid = "2.5.4.6";

	private static readonly Regex[] TaiwanOwnerPatterns = CompilePatterns(
		@"\bchunghwa\s+telecom\b",
		@"\bepki\b",
		@"\btaiwan-ca\b",
		@"\btwca\b",
		@"\bgovernment\s+root\s+certification\s+authority\b",
		@"\bgrca\b");

	private static readonly Regex[] CnOwnerPatterns = CompilePatterns(
		@"\bchina\s+financial\s+certification\s+authority\b",
		@"\bcfca\b",
		@"\bguangdong\s+certificate\s+authority\b",
		@"\bglobal\s+digital\s+cybersecurity\s+authority\b",
		@"\bgdca\b",
		@"\bshanghai\s+electronic\s+certification\b",
		@"\bsheca\b",
		@"\bunitrust\b",
		@"\bitruschina\b",
		@"\bvtrus\b",
		@"\bbeijing\s+digital\s+certificate\b",
		@"\bbeijing\s+certificate\s+authority\b",
		@"\bbjca\b",
		@"\bchina\s+internet\s+network\s+information\s+center\b",
		@"\bcnnic\b",
		@"\bwosign\b",
		@"\bstartcom\b",
		@"\bwotrus\b",
		@"\bsrca\b",
		@"\boscca\b");

	private static readonly Regex[] HkMoOwnerPatterns = CompilePatterns(
		@"\bhongkong\s+post\b",
		@"\bcertizen\b",
		@"\bdigi-sign\b",
		@"\bmacao\s+post\b",
		@"\besigntrust\b");

	private static readonly Regex[] GlobalMaliciousOwnerPatterns = CompilePatterns(
		@"\bdarkmatter\b",
		@"\buae\s+gov\b",
		@"\bqaznet\b",
		@"\bt[uü]rktrust\b",
		@"\bsuperfish\b",
		@"\bblue\s+coat\b");

	private static readonly Regex PemBlockRegex = new(
		@"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
		RegexOptions.Singleline | RegexOptions.Compiled);

	private static readonly Regex SlugReplaceRegex = new(
		@"[^a-z0-9]+",
		RegexOptions.Compiled);

	public static Dictionary<string, PresetDefinition> CreateStandardPresets() =>
		new(StringComparer.Ordinal) {
			["balanced"] = new(
				[CertRegion.Cn, CertRegion.GlobalMalicious],
				[CertCategory.RootCa, CertCategory.CrossSignedCa, CertCategory.IntermediateCa, CertCategory.OrgTls, CertCategory.CodeSigning],
				[CodeSigningTier.Intrusive]),
			["strict"] = new(
				[CertRegion.Cn, CertRegion.HkMo, CertRegion.GlobalMalicious],
				[CertCategory.RootCa, CertCategory.CrossSignedCa, CertCategory.IntermediateCa, CertCategory.LocalCa, CertCategory.OrgTls, CertCategory.CodeSigning],
				[CodeSigningTier.Intrusive, CodeSigningTier.BigTech]),
			["ca-only"] = new(
				[CertRegion.Cn, CertRegion.GlobalMalicious],
				[CertCategory.RootCa, CertCategory.CrossSignedCa, CertCategory.IntermediateCa, CertCategory.OrgTls],
				[])
		};

	public static string? ExtractPemBlock(string? rawText) {
		if (string.IsNullOrWhiteSpace(rawText)) {
			return null;
		}

		var cleaned = rawText.Trim().Trim('\'', '"');
		var match = PemBlockRegex.Match(cleaned);
		if (!match.Success) {
			return null;
		}

		var lines = match.Value
			.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
			.Select(static line => line.Trim())
			.Where(static line => line.Length > 0);
		return string.Join('\n', lines) + "\n";
	}

	public static ParsedCcadbCert ParseCertificate(string pem) {
		using var cert = X509Certificate2.CreateFromPem(pem);
		var loaded = X509CertificateHelper.FromX509Certificate2(cert);
		var countries = ExtractCountries(cert.SubjectName);
		return new ParsedCcadbCert(pem, loaded, countries);
	}

	public static IReadOnlyList<string> ExtractCountries(X500DistinguishedName subjectName) {
		var countries = new List<string>();
		foreach (var rdn in subjectName.EnumerateRelativeDistinguishedNames()) {
			if (!rdn.HasMultipleElements) {
				if (string.Equals(rdn.GetSingleElementType().Value, CountryOid, StringComparison.Ordinal)) {
					AddCountry(countries, rdn.GetSingleElementValue());
				}
			}
			else {
				ExtractMultiValuedCountries(rdn.RawData, countries);
			}
		}

		return countries;
	}

	public static bool IsTaiwanCert(ParsedCcadbCert parsed, string owner, string name) {
		if (parsed.Cert.IsTaiwanSubject || parsed.Countries.Contains("TW", StringComparer.OrdinalIgnoreCase)) {
			return true;
		}

		var combined = $"{owner} {name}";
		return MatchesAny(TaiwanOwnerPatterns, combined);
	}

	public static CertRegion? ClassifyPrimaryRegion(ParsedCcadbCert parsed, string owner, string name) {
		if (IsTaiwanCert(parsed, owner, name)) {
			return null;
		}

		var combined = $"{owner} {name}";
		if (MatchesAny(GlobalMaliciousOwnerPatterns, combined)) {
			return CertRegion.GlobalMalicious;
		}

		if (parsed.Countries.Any(static c => string.Equals(c, "HK", StringComparison.OrdinalIgnoreCase) || string.Equals(c, "MO", StringComparison.OrdinalIgnoreCase))
			|| MatchesAny(HkMoOwnerPatterns, combined)) {
			return CertRegion.HkMo;
		}

		if (parsed.Countries.Contains("CN", StringComparer.OrdinalIgnoreCase) || MatchesAny(CnOwnerPatterns, combined)) {
			return CertRegion.Cn;
		}

		return null;
	}

	public static string MakeSlug(string prefix, string name, string sha256) {
		var slug = SlugReplaceRegex.Replace(name.ToLowerInvariant(), "-").Trim('-');
		if (slug.Length > 36) {
			slug = slug[..36].TrimEnd('-');
		}

		if (slug.Length == 0) {
			slug = "cert";
		}

		return $"{prefix}-{slug}-{sha256[..8]}";
	}

	public static string RegionSlug(CertRegion region) =>
		region switch {
			CertRegion.HkMo => "hk_mo",
			CertRegion.GlobalMalicious => "global_malicious",
			_ => "cn"
		};

	public static bool IsEligibleBaseRoot(
		IReadOnlyDictionary<string, string> row,
		ParsedCcadbCert parsed,
		bool hasMozillaStatusCol,
		bool hasTrustBitsCol,
		bool isRemovedOrIntermediateCsv,
		DateTimeOffset nowUtc) {
		if (isRemovedOrIntermediateCsv) {
			return false;
		}

		var recType = GetField(row, "Certificate Record Type").ToLowerInvariant();
		var revStatus = GetField(row, "Revocation Status").ToLowerInvariant();
		var isRevoked = revStatus is "revoked" or "parent cert revoked";
		if (!parsed.IsSelfSigned || recType.Contains("intermediate", StringComparison.Ordinal) || isRevoked) {
			return false;
		}

		if (parsed.Cert.NotAfter <= nowUtc) {
			return false;
		}

		if (GetField(row, "NSS Release When Removed").Length > 0
			|| GetField(row, "Firefox Release When Removed").Length > 0) {
			return false;
		}

		if (hasMozillaStatusCol) {
			var mozStatus = GetField(row, "Mozilla Status").ToLowerInvariant();
			if (!string.Equals(mozStatus, "included", StringComparison.Ordinal)) {
				return false;
			}
		}

		if (hasTrustBitsCol) {
			var bits = FirstNonEmpty(row, "Trust Bits", "Trust Bits for Root Cert");
			if (!bits.Contains("websites", StringComparison.OrdinalIgnoreCase)) {
				return false;
			}
		}

		return true;
	}

	public static string FirstNonEmpty(IReadOnlyDictionary<string, string> row, params string[] keys) {
		foreach (var key in keys) {
			var val = GetField(row, key);
			if (val.Length > 0) {
				return val;
			}
		}

		return string.Empty;
	}

	public static string GetField(IReadOnlyDictionary<string, string> row, string key) =>
		row.TryGetValue(key, out var val) ? val.Trim() : string.Empty;

	private static Regex[] CompilePatterns(params string[] patterns) =>
		[.. patterns.Select(static p => new Regex(p, RegexOptions.IgnoreCase | RegexOptions.Compiled))];

	private static bool MatchesAny(Regex[] patterns, string text) {
		foreach (var pattern in patterns) {
			if (pattern.IsMatch(text)) {
				return true;
			}
		}

		return false;
	}

	private static void AddCountry(List<string> countries, string? value) {
		if (string.IsNullOrWhiteSpace(value)) {
			return;
		}

		var normalized = value.Trim().ToUpperInvariant();
		if (!countries.Contains(normalized, StringComparer.OrdinalIgnoreCase)) {
			countries.Add(normalized);
		}
	}

	private static void ExtractMultiValuedCountries(ReadOnlyMemory<byte> rdnRawData, List<string> countries) {
		var reader = new AsnReader(rdnRawData, AsnEncodingRules.BER);
		var setReader = reader.ReadSetOf();
		while (setReader.HasData) {
			var seqReader = setReader.ReadSequence();
			var oid = seqReader.ReadObjectIdentifier();
			if (string.Equals(oid, CountryOid, StringComparison.Ordinal) && seqReader.HasData) {
				var tag = seqReader.PeekTag();
				var value = seqReader.ReadCharacterString((UniversalTagNumber)tag.TagValue);
				AddCountry(countries, value);
			}
		}
	}
}

internal static class Rfc4180CsvReader {
	public static (IReadOnlyList<string> Headers, List<Dictionary<string, string>> Rows) ReadFile(string path) {
		var text = File.ReadAllText(path, Encoding.UTF8);
		if (text.Length > 0 && text[0] == '\uFEFF') {
			text = text[1..];
		}

		var records = ParseRecords(text);
		if (records.Count == 0) {
			return ([], []);
		}

		var headers = records[0];
		var rows = new List<Dictionary<string, string>>(Math.Max(0, records.Count - 1));
		for (var r = 1; r < records.Count; r++) {
			var fields = records[r];
			if (fields.Count == 1 && string.IsNullOrWhiteSpace(fields[0])) {
				continue;
			}

			var dict = new Dictionary<string, string>(headers.Count, StringComparer.Ordinal);
			for (var c = 0; c < headers.Count; c++) {
				dict[headers[c]] = c < fields.Count ? fields[c] : string.Empty;
			}

			rows.Add(dict);
		}

		return (headers, rows);
	}

	private static List<List<string>> ParseRecords(string text) {
		var records = new List<List<string>>();
		var currentRow = new List<string>();
		var field = new List<char>(64);
		var inQuotes = false;
		var i = 0;

		while (i < text.Length) {
			var ch = text[i];
			if (inQuotes) {
				if (ch == '"') {
					if (i + 1 < text.Length && text[i + 1] == '"') {
						field.Add('"');
						i += 2;
					}
					else {
						inQuotes = false;
						i++;
					}
				}
				else {
					field.Add(ch);
					i++;
				}
			}
			else if (ch == '"' && field.Count == 0) {
				inQuotes = true;
				i++;
			}
			else if (ch == ',') {
				currentRow.Add(new string([.. field]));
				field.Clear();
				i++;
			}
			else if (ch is '\r' or '\n') {
				if (ch == '\r' && i + 1 < text.Length && text[i + 1] == '\n') {
					i++;
				}

				currentRow.Add(new string([.. field]));
				field.Clear();
				records.Add(currentRow);
				currentRow = [];
				i++;
			}
			else {
				field.Add(ch);
				i++;
			}
		}

		if (field.Count > 0 || currentRow.Count > 0) {
			currentRow.Add(new string([.. field]));
			records.Add(currentRow);
		}

		return records;
	}
}
