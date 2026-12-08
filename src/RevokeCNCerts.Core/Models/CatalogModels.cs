using System.Text.Json.Serialization;

namespace RevokeCNCerts.Core.Models;

public enum CertRegion {
	[JsonStringEnumMemberName("cn")]
	Cn,
	[JsonStringEnumMemberName("hk_mo")]
	HkMo,
	[JsonStringEnumMemberName("global_malicious")]
	GlobalMalicious
}

public enum CertCategory {
	[JsonStringEnumMemberName("root_ca")]
	RootCa,
	[JsonStringEnumMemberName("cross_signed_ca")]
	CrossSignedCa,
	[JsonStringEnumMemberName("intermediate_ca")]
	IntermediateCa,
	[JsonStringEnumMemberName("local_ca")]
	LocalCa,
	[JsonStringEnumMemberName("org_tls")]
	OrgTls,
	[JsonStringEnumMemberName("code_signing")]
	CodeSigning
}

public enum CertSeverity {
	[JsonStringEnumMemberName("high")]
	High,
	[JsonStringEnumMemberName("medium")]
	Medium,
	[JsonStringEnumMemberName("low")]
	Low
}

public enum CodeSigningTier {
	[JsonStringEnumMemberName("intrusive")]
	Intrusive,
	[JsonStringEnumMemberName("bigtech")]
	BigTech
}

public sealed record PresetDefinition(
	IReadOnlyList<CertRegion> Regions,
	IReadOnlyList<CertCategory> Categories,
	IReadOnlyList<CodeSigningTier> CodeSigningTiers);

public sealed record CertEntry(
	string Id,
	string Name,
	string Org,
	string Sha256,
	string Sha1,
	string SpkiSha256,
	CertRegion Region,
	CertCategory Category,
	CertSeverity Severity,
	CodeSigningTier? Tier,
	IReadOnlyList<string> Platforms,
	DateTimeOffset NotBefore,
	DateTimeOffset NotAfter,
	string CertPath,
	string Source,
	string Notes);

public sealed record CatalogIndex(
	int SchemaVersion,
	int Serial,
	IReadOnlyDictionary<string, PresetDefinition> Presets,
	IReadOnlyList<CertEntry> Entries);

public sealed record ReleaseManifest(
	int SchemaVersion,
	string Version,
	int Serial,
	string KeyId,
	DateTimeOffset PublishedAt,
	IReadOnlyDictionary<string, string> FilesSha256);