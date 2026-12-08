using System.Globalization;
using System.Text.Json;

using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Serialization;

using Xunit;

namespace RevokeCNCerts.Tests.Core;

public sealed class CoreJsonContextTests {
	[Fact]
	public void CatalogIndexRoundTripsUsingSourceGeneratedContext() {
		var index = new CatalogIndex(
			SchemaVersion: 1,
			Serial: 42,
			Presets: new Dictionary<string, PresetDefinition>(StringComparer.Ordinal) {
				["balanced"] = new(
					[CertRegion.Cn, CertRegion.GlobalMalicious],
					[CertCategory.RootCa, CertCategory.CrossSignedCa, CertCategory.IntermediateCa, CertCategory.OrgTls, CertCategory.CodeSigning],
					[CodeSigningTier.Intrusive])
			},
			Entries: [
				new CertEntry(
					Id: "cn-cfca-ev-root",
					Name: "CFCA EV ROOT",
					Org: "China Financial Certification Authority",
					Sha256: new string('a', 64),
					Sha1: new string('b', 40),
					SpkiSha256: new string('c', 64),
					Region: CertRegion.Cn,
					Category: CertCategory.RootCa,
					Severity: CertSeverity.High,
					Tier: null,
					Platforms: ["all"],
					NotBefore: DateTimeOffset.Parse("2012-08-08T03:07:01Z", CultureInfo.InvariantCulture),
					NotAfter: DateTimeOffset.Parse("2029-12-31T03:07:01Z", CultureInfo.InvariantCulture),
					CertPath: "certs/" + new string('a', 64) + ".pem",
					Source: "CCADB",
					Notes: "Active root")
			]);

		var json = JsonSerializer.Serialize(index, CoreJsonContext.Default.CatalogIndex);
		Assert.Contains("\"hk_mo\"", JsonSerializer.Serialize(CertRegion.HkMo, CoreJsonContext.Default.CertRegion), StringComparison.Ordinal);
		Assert.Contains("\"cross_signed_ca\"", json, StringComparison.Ordinal);
		Assert.Contains("\"intrusive\"", json, StringComparison.Ordinal);
		Assert.Contains("\"bigtech\"", JsonSerializer.Serialize(CodeSigningTier.BigTech, CoreJsonContext.Default.CodeSigningTier), StringComparison.Ordinal);

		var restored = JsonSerializer.Deserialize(json, CoreJsonContext.Default.CatalogIndex);
		Assert.NotNull(restored);
		Assert.Equal(42, restored.Serial);
		Assert.Single(restored.Entries);
		Assert.Equal("cn-cfca-ev-root", restored.Entries[0].Id);
	}

	[Fact]
	public void UserConfigAndOwnedLedgerRoundTripUsingSourceGeneratedContext() {
		var config = new UserConfig(
			CatalogUrl: "https://example.invalid/catalog/",
			CatalogPath: null,
			CatalogPublicKeyPem: null,
			VerifySignature: true,
			Policy: new DesiredPolicy(
				Preset: "balanced",
				IncludeHkMo: true,
				IncludeLocalCa: null,
				IncludeGlobalMalicious: true,
				CodeSigning: CodeSigningMode.Intrusive,
				IncludeExpired: false),
			Allowlist: new AllowlistConfig(["deadbeef"], ["Example Org"]),
			DisabledAdapters: ["os-nixos"],
			Proxy: "http://127.0.0.1:23333");

		var configJson = JsonSerializer.Serialize(config, CoreJsonContext.Default.UserConfig);
		Assert.Contains("\"catalog_url\"", configJson, StringComparison.Ordinal);
		Assert.Contains("\"include_hk_mo\"", configJson, StringComparison.Ordinal);
		var restoredConfig = JsonSerializer.Deserialize(configJson, CoreJsonContext.Default.UserConfig);
		Assert.NotNull(restoredConfig);
		Assert.Equal("balanced", restoredConfig.Policy.Preset);
		Assert.True(restoredConfig.Policy.IncludeHkMo);

		var ledger = new OwnedLedger(
			SchemaVersion: 1,
			LastCatalogSerial: 42,
			LastSyncAt: DateTimeOffset.Parse("2026-12-08T12:00:00Z", CultureInfo.InvariantCulture),
			Adapters: new Dictionary<string, AdapterLedgerEntry>(StringComparer.Ordinal) {
				["os-windows::LocalMachine"] = new(
					AdapterId: "os-windows",
					InstanceId: "LocalMachine",
					OwnedSha256: [new string('a', 64)],
					ArchivedCerts: [new ArchivedCert("alias1", new string('a', 64), "AQID")])
			});

		var ledgerJson = JsonSerializer.Serialize(ledger, CoreJsonContext.Default.OwnedLedger);
		var restoredLedger = JsonSerializer.Deserialize(ledgerJson, CoreJsonContext.Default.OwnedLedger);
		Assert.NotNull(restoredLedger);
		Assert.Equal(42, restoredLedger.LastCatalogSerial);
		Assert.Single(restoredLedger.Adapters);
	}
}