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
	IReadOnlyList<string>? Sha256 = null,
	IReadOnlyList<string>? Orgs = null) {
	public static readonly AllowlistConfig Empty = new([], []);

	public IReadOnlyList<string> Sha256 { get; init; } = Sha256 ?? [];
	public IReadOnlyList<string> Orgs { get; init; } = Orgs ?? [];
}

public sealed record DesiredPolicy(
	string? Preset = "balanced",
	bool? IncludeHkMo = null,
	bool? IncludeLocalCa = null,
	bool? IncludeGlobalMalicious = null,
	CodeSigningMode? CodeSigning = null,
	bool? IncludeExpired = null) {
	public static readonly DesiredPolicy Default = new("balanced", null, null, null, null, null);

	public string Preset { get; init; } = string.IsNullOrWhiteSpace(Preset) ? "balanced" : Preset;
}

public sealed record UserConfig(
	string? CatalogUrl = UserConfig.DefaultCatalogUrl,
	string? CatalogPath = null,
	string? CatalogPublicKeyPem = null,
	bool VerifySignature = true,
	DesiredPolicy? Policy = null,
	AllowlistConfig? Allowlist = null,
	IReadOnlyList<string>? DisabledAdapters = null,
	string? Proxy = null,
	bool ForceBrowserPolicy = false) {
	public const string DefaultCatalogUrl = "https://github.com/al0rid4l/RevokeCNCerts/releases/download/catalog-latest/";

	public string CatalogUrl { get; init; } = string.IsNullOrWhiteSpace(CatalogUrl) ? DefaultCatalogUrl : CatalogUrl;
	public DesiredPolicy Policy { get; init; } = Policy ?? DesiredPolicy.Default;
	public AllowlistConfig Allowlist { get; init; } = Allowlist ?? AllowlistConfig.Empty;
	public IReadOnlyList<string> DisabledAdapters { get; init; } = DisabledAdapters ?? [];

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