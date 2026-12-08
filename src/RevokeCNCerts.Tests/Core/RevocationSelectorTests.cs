using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Core;

public sealed class RevocationSelectorTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_SelTests_" + Guid.NewGuid().ToString("N"));
	private readonly LoadedCatalog _catalog;
	private readonly DateTimeOffset _now = new(2026, 12, 8, 0, 0, 0, TimeSpan.Zero);

	public RevocationSelectorTests() {
		Directory.CreateDirectory(_tempRoot);
		var validBefore = _now.AddYears(-2);
		var validAfter = _now.AddYears(2);
		var expiredBefore = _now.AddYears(-5);
		var expiredAfter = _now.AddDays(-10);

		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN", validBefore, validAfter);
		var cnLocal = EphemeralCertFactory.CreateRootCa("CN=CN Local CA, C=CN", validBefore, validAfter);
		var hkRoot = EphemeralCertFactory.CreateRootCa("CN=HK Root, C=HK", validBefore, validAfter);
		var globalExpired = EphemeralCertFactory.CreateRootCa("CN=Global MITM, C=AE", expiredBefore, expiredAfter);
		var cnMediumExpired = EphemeralCertFactory.CreateRootCa("CN=CN Old Org TLS, C=CN", expiredBefore, expiredAfter);
		var cnHighExpired = EphemeralCertFactory.CreateRootCa("CN=CN High Expired, C=CN", expiredBefore, expiredAfter);
		var csIntrusiveExpired = EphemeralCertFactory.CreateCodeSigningLeaf("CN=Intrusive Co, C=CN", expiredBefore, expiredAfter);
		var csBigTech = EphemeralCertFactory.CreateCodeSigningLeaf("CN=BigTech Co, C=CN", validBefore, validAfter);

		var items = new List<(CertEntry, GeneratedCert)> {
			(EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High), cnRoot),
			(EphemeralCertFactory.CreateEntry("cn-local", "CN Local", "SRCA", cnLocal, CertRegion.Cn, CertCategory.LocalCa, CertSeverity.Medium), cnLocal),
			(EphemeralCertFactory.CreateEntry("hk-root", "HK Root", "HKPost", hkRoot, CertRegion.HkMo, CertCategory.RootCa, CertSeverity.High), hkRoot),
			(EphemeralCertFactory.CreateEntry("global-exp", "Global MITM", "DarkMatter", globalExpired, CertRegion.GlobalMalicious, CertCategory.RootCa, CertSeverity.Medium), globalExpired),
			(EphemeralCertFactory.CreateEntry("cn-med-exp", "CN Med Expired", "OldOrg", cnMediumExpired, CertRegion.Cn, CertCategory.OrgTls, CertSeverity.Medium), cnMediumExpired),
			(EphemeralCertFactory.CreateEntry("cn-high-exp", "CN High Expired", "WoSign", cnHighExpired, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High), cnHighExpired),
			(EphemeralCertFactory.CreateEntry("cs-intrusive-exp", "Intrusive CS", "IntrusiveCo", csIntrusiveExpired, CertRegion.Cn, CertCategory.CodeSigning, CertSeverity.Medium, CodeSigningTier.Intrusive), csIntrusiveExpired),
			(EphemeralCertFactory.CreateEntry("cs-bigtech", "BigTech CS", "BigTechCo", csBigTech, CertRegion.Cn, CertCategory.CodeSigning, CertSeverity.Low, CodeSigningTier.BigTech), csBigTech)
		};

		var dir = Path.Combine(_tempRoot, "catalog");
		EphemeralCertFactory.WriteValidCatalogDirectory(dir, serial: 1, items);
		_catalog = CatalogLoader.LoadAndVerify(dir);
	}

	[Fact]
	public void BalancedPresetOnWindowsSelectsExpectedEntriesAndRespectsExpirationRules() {
		var selected = RevocationSelector.Select(_catalog, DesiredPolicy.Default, AllowlistConfig.Empty, "windows", _now);
		var ids = selected.Select(static x => x.Metadata.Id).ToHashSet(StringComparer.Ordinal);

		Assert.Contains("cn-root", ids);
		Assert.Contains("global-exp", ids);
		Assert.Contains("cn-high-exp", ids);
		Assert.Contains("cs-intrusive-exp", ids);
		Assert.DoesNotContain("cn-med-exp", ids);
		Assert.DoesNotContain("cn-local", ids);
		Assert.DoesNotContain("hk-root", ids);
		Assert.DoesNotContain("cs-bigtech", ids);
	}

	[Fact]
	public void BalancedPresetOnLinuxExcludesWindowsCodeSigning() {
		var selected = RevocationSelector.Select(_catalog, DesiredPolicy.Default, AllowlistConfig.Empty, "linux", _now);
		var ids = selected.Select(static x => x.Metadata.Id).ToHashSet(StringComparer.Ordinal);

		Assert.DoesNotContain("cs-intrusive-exp", ids);
		Assert.DoesNotContain("cs-bigtech", ids);
		Assert.Contains("cn-root", ids);
	}

	[Fact]
	public void StrictPresetAndIncludeExpiredSelectAllMatchingEntries() {
		var policy = new DesiredPolicy("strict", null, null, null, null, IncludeExpired: true);
		var selected = RevocationSelector.Select(_catalog, policy, AllowlistConfig.Empty, "windows", _now);
		var ids = selected.Select(static x => x.Metadata.Id).ToHashSet(StringComparer.Ordinal);

		Assert.Equal(8, ids.Count);
	}

	[Fact]
	public void CaOnlyWithOrthogonalOverridesComposesCleanly() {
		var policy = new DesiredPolicy("ca-only", IncludeHkMo: true, IncludeLocalCa: false, IncludeGlobalMalicious: true, CodeSigning: CodeSigningMode.Intrusive, IncludeExpired: false);
		var selected = RevocationSelector.Select(_catalog, policy, AllowlistConfig.Empty, "windows", _now);
		var ids = selected.Select(static x => x.Metadata.Id).ToHashSet(StringComparer.Ordinal);

		Assert.Contains("hk-root", ids);
		Assert.Contains("cs-intrusive-exp", ids);
		Assert.DoesNotContain("cs-bigtech", ids);
		Assert.DoesNotContain("cn-local", ids);
	}

	[Fact]
	public void AllowlistOverridesStrictPresetBySha256AndOrg() {
		var cnRootSha = _catalog.Entries.Single(static x => x.Metadata.Id == "cn-root").Metadata.Sha256;
		var allowlist = new AllowlistConfig([cnRootSha], ["HKPost"]);
		var policy = new DesiredPolicy("strict", null, null, null, null, IncludeExpired: true);

		var selected = RevocationSelector.Select(_catalog, policy, allowlist, "windows", _now);
		var ids = selected.Select(static x => x.Metadata.Id).ToHashSet(StringComparer.Ordinal);

		Assert.DoesNotContain("cn-root", ids);
		Assert.DoesNotContain("hk-root", ids);
		Assert.Contains("cs-bigtech", ids);
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}
}