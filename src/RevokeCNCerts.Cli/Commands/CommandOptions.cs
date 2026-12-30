using RevokeCNCerts.Core.Models;

namespace RevokeCNCerts.Cli.Commands;

internal record PolicyCommandOptions {
	public string? Preset { get; init; }
	public bool? IncludeHkMo { get; init; }
	public bool? IncludeLocalCa { get; init; }
	public bool? IncludeGlobalMalicious { get; init; }
	public CodeSigningMode? CodeSigning { get; init; }
	public bool? IncludeExpired { get; init; }
	public TargetScope? Scope { get; init; }
	public IReadOnlyList<string> Targets { get; init; } = [];
	public string? CatalogPath { get; init; }
	public string Format { get; init; } = "text";
	public bool? ForceBrowserPolicy { get; init; }
}

internal sealed record ApplyCommandOptions : PolicyCommandOptions {
	public bool Yes { get; init; }
	public bool NoSave { get; init; }
}

internal sealed record SyncCommandOptions {
	public bool Quiet { get; init; }
	public bool WithDbUpdate { get; init; }
	public TargetScope? Scope { get; init; }
	public string? CatalogPath { get; init; }
	public string? Proxy { get; init; }
}

internal sealed record VerifyCommandOptions {
	public string Format { get; init; } = "text";
	public string? CatalogPath { get; init; }
	public IReadOnlyList<string> Targets { get; init; } = [];
}

internal sealed record RestoreCommandOptions {
	public bool RawBaseline { get; init; }
	public bool Force { get; init; }
	public TargetScope? Scope { get; init; }
}

internal sealed record DbUpdateCommandOptions {
	public bool AllowDowngrade { get; init; }
	public TargetScope? Scope { get; init; }
	public string? Proxy { get; init; }
}

internal sealed record DbListCommandOptions {
	public string? CatalogPath { get; init; }
	public string? Region { get; init; }
	public string? Category { get; init; }
}

internal sealed record ExportCommandOptions : PolicyCommandOptions {
	public string? OutputPath { get; init; }
}

internal sealed record AllowlistCommandOptions {
	public IReadOnlyList<string> Sha256 { get; init; } = [];
	public IReadOnlyList<string> Orgs { get; init; } = [];
	public TargetScope? Scope { get; init; }
	public string Format { get; init; } = "text";
}