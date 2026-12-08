namespace RevokeCNCerts.Core.Models;

public sealed record ArchivedCert(
	string Alias,
	string Sha256,
	string Base64Der);

public sealed record AdapterLedgerEntry(
	string AdapterId,
	string InstanceId,
	IReadOnlyList<string> OwnedSha256,
	IReadOnlyList<ArchivedCert> ArchivedCerts,
	TargetScope? Scope = null) {
	public static AdapterLedgerEntry Empty(string adapterId, string instanceId, TargetScope? scope = null) =>
		new(adapterId, instanceId, [], [], scope);
}

public sealed record OwnedLedger(
	int SchemaVersion,
	int LastCatalogSerial,
	DateTimeOffset? LastSyncAt,
	IReadOnlyDictionary<string, AdapterLedgerEntry> Adapters) {
	public static readonly OwnedLedger Empty = new(
		1,
		0,
		null,
		new Dictionary<string, AdapterLedgerEntry>(StringComparer.Ordinal));

	public static string MakeKey(string adapterId, string instanceId) =>
		string.Concat(adapterId, "::", instanceId);
}

public sealed record BaselineFileRecord(
	string AdapterId,
	string TargetPath,
	string BackupFileName,
	string OriginalSha256,
	string? PostApplySha256,
	DateTimeOffset CapturedAt);

public sealed record BaselineManifest(
	int SchemaVersion,
	IReadOnlyDictionary<string, BaselineFileRecord> Files) {
	public static readonly BaselineManifest Empty = new(
		1,
		new Dictionary<string, BaselineFileRecord>(StringComparer.Ordinal));
}