using System.Text.Json.Serialization;

namespace RevokeCNCerts.Core.Models;

public enum TargetCategory {
	[JsonStringEnumMemberName("os")]
	Os,
	[JsonStringEnumMemberName("browser")]
	Browser,
	[JsonStringEnumMemberName("runtime")]
	Runtime,
	[JsonStringEnumMemberName("app")]
	App
}

public enum TargetMode {
	[JsonStringEnumMemberName("mutating")]
	Mutating,
	[JsonStringEnumMemberName("verify_only")]
	VerifyOnly,
	[JsonStringEnumMemberName("declarative_export")]
	DeclarativeExport
}

public enum TrustStoreModel {
	[JsonStringEnumMemberName("explicit_distrust")]
	ExplicitDistrust,
	[JsonStringEnumMemberName("positive_trust_only")]
	PositiveTrustOnly
}

public enum VerifyStatus {
	[JsonStringEnumMemberName("protected")]
	Protected,
	[JsonStringEnumMemberName("inherited")]
	Inherited,
	[JsonStringEnumMemberName("partially_protected")]
	PartiallyProtected,
	[JsonStringEnumMemberName("drifted")]
	Drifted,
	[JsonStringEnumMemberName("not_installed")]
	NotInstalled,
	[JsonStringEnumMemberName("unsupported")]
	Unsupported
}

public static class ExitCodes {
	public const int Ok = 0;
	public const int Error = 1;
	public const int Drifted = 2;
	public const int ElevationRequired = 3;
}

public sealed record TargetInstance(
	string AdapterId,
	string InstanceId,
	string DisplayName,
	TargetScope Scope,
	string? Location = null);

public sealed record TargetPlan(
	TargetInstance Instance,
	IReadOnlyList<string> ToAddSha256,
	IReadOnlyList<string> ToRemoveSha256,
	IReadOnlyList<string> AlreadySatisfiedSha256,
	IReadOnlyList<string> UnsupportedSha256,
	string? Notes = null,
	int CatalogSerial = 0);

public sealed record ApplyResult(
	TargetInstance Instance,
	bool Succeeded,
	IReadOnlyList<string> AddedSha256,
	IReadOnlyList<string> RemovedSha256,
	IReadOnlyList<ArchivedCert> ArchivedCerts,
	string? ErrorMessage = null,
	string? Notes = null);

public sealed record VerifyResult(
	TargetInstance Instance,
	VerifyStatus Status,
	IReadOnlyList<string> CoveredSha256,
	IReadOnlyList<string> MissingSha256,
	IReadOnlyList<string> UnsupportedSha256,
	string? Reason = null);