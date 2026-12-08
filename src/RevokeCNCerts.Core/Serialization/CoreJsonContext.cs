using System.Text.Json.Serialization;

using RevokeCNCerts.Core.Models;

namespace RevokeCNCerts.Core.Serialization;

[JsonSourceGenerationOptions(
	PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
	WriteIndented = true,
	UseStringEnumConverter = true)]
[JsonSerializable(typeof(CertRegion))]
[JsonSerializable(typeof(CertCategory))]
[JsonSerializable(typeof(CertSeverity))]
[JsonSerializable(typeof(CodeSigningTier))]
[JsonSerializable(typeof(TargetScope))]
[JsonSerializable(typeof(CodeSigningMode))]
[JsonSerializable(typeof(TargetCategory))]
[JsonSerializable(typeof(TargetMode))]
[JsonSerializable(typeof(TrustStoreModel))]
[JsonSerializable(typeof(VerifyStatus))]
[JsonSerializable(typeof(PresetDefinition))]
[JsonSerializable(typeof(CertEntry))]
[JsonSerializable(typeof(CatalogIndex))]
[JsonSerializable(typeof(ReleaseManifest))]
[JsonSerializable(typeof(AllowlistConfig))]
[JsonSerializable(typeof(DesiredPolicy))]
[JsonSerializable(typeof(UserConfig))]
[JsonSerializable(typeof(TargetInstance))]
[JsonSerializable(typeof(TargetPlan))]
[JsonSerializable(typeof(ApplyResult))]
[JsonSerializable(typeof(VerifyResult))]
[JsonSerializable(typeof(ArchivedCert))]
[JsonSerializable(typeof(AdapterLedgerEntry))]
[JsonSerializable(typeof(OwnedLedger))]
[JsonSerializable(typeof(BaselineFileRecord))]
[JsonSerializable(typeof(BaselineManifest))]
public sealed partial class CoreJsonContext : JsonSerializerContext;