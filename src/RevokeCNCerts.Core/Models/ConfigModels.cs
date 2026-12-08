using System.Text.Json.Serialization;

namespace RevokeCNCerts.Core.Models;

public enum TargetScope {
	[JsonStringEnumMemberName("all")]
	All,
	[JsonStringEnumMemberName("system")]
	System,
	[JsonStringEnumMemberName("user")]
	User
}

public enum CodeSigningMode {
	[JsonStringEnumMemberName("none")]
	None,
	[JsonStringEnumMemberName("intrusive")]
	Intrusive,
	[JsonStringEnumMemberName("all")]
	All
}

public sealed record AllowlistConfig(
	IReadOnlyList<string> Sha256,
	IReadOnlyList<string> Orgs) {
	public static readonly AllowlistConfig Empty = new([], []);
}

public sealed record DesiredPolicy(
	string Preset,
	bool? IncludeHkMo,
	bool? IncludeLocalCa,
	bool? IncludeGlobalMalicious,
	CodeSigningMode? CodeSigning,
	bool? IncludeExpired) {
	public static readonly DesiredPolicy Default = new("balanced", null, null, null, null, null);
}

public sealed record UserConfig(
	string CatalogUrl,
	string? CatalogPath,
	string? CatalogPublicKeyPem,
	bool VerifySignature,
	DesiredPolicy Policy,
	AllowlistConfig Allowlist,
	IReadOnlyList<string> DisabledAdapters,
	string? Proxy) {
	public const string DefaultCatalogUrl = "https://github.com/al0rid4l/RevokeCNCerts/releases/latest/download/";

	public static readonly UserConfig Default = new(
		CatalogUrl: DefaultCatalogUrl,
		CatalogPath: null,
		CatalogPublicKeyPem: null,
		VerifySignature: true,
		Policy: DesiredPolicy.Default,
		Allowlist: AllowlistConfig.Empty,
		DisabledAdapters: [],
		Proxy: null);
}