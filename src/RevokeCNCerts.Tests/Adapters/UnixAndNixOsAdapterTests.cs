using System.Security.Cryptography;
using System.Text;

using RevokeCNCerts.Adapters.Os;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Linux;
using RevokeCNCerts.Tests.Engines;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Adapters;

public sealed class UnixAndNixOsAdapterTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_UnixAdapters_" + Guid.NewGuid().ToString("N"));

	public UnixAndNixOsAdapterTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void NixOsAdapterWritesModuleRestoresUserOwnershipAndVerifiesLiveBundle() {
		var rootFs = Path.Combine(_tempRoot, "nixos");
		Directory.CreateDirectory(Path.Combine(rootFs, "etc", "ssl", "certs"));
		File.WriteAllText(Path.Combine(rootFs, "etc", "NIXOS"), "");

		var revokedRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var trustedRoot = EphemeralCertFactory.CreateRootCa("CN=Trusted Root, C=US");
		using var crossKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var cross = EphemeralCertFactory.CreateCrossSignedCa("CN=CN Cross, C=CN", crossKey, trustedRoot.Certificate);

		var bundlePath = Path.Combine(rootFs, "etc", "ssl", "certs", "ca-bundle.crt");
		File.WriteAllText(bundlePath, trustedRoot.Pem + revokedRoot.Pem, new UTF8Encoding(false));

		var rootLoaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", revokedRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(revokedRoot.Certificate));
		var crossLoaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-cross", "CN Cross", "CFCA", cross, CertRegion.Cn, CertCategory.CrossSignedCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cross.Certificate));
		var desired = new List<LoadedCertEntry> { rootLoaded, crossLoaded };

		var userHome = Path.Combine(_tempRoot, "home", "alice");
		var ownership = new RecordingOwnershipRestorer();
		var adapter = new NixOsAdapter(ownership, rootPrefix: rootFs, userHomeOverride: userHome);

		var userInstance = Assert.Single(adapter.Detect(TargetScope.User));
		var owned = AdapterLedgerEntry.Empty(adapter.Id, userInstance.InstanceId);
		var plan = adapter.Plan(userInstance, desired, owned);

		var apply = adapter.Apply(
			plan,
			desired.ToDictionary(static x => x.Metadata.Sha256, StringComparer.OrdinalIgnoreCase),
			new BaselineBackupManager(ownership),
			Path.Combine(_tempRoot, "baseline"),
			owned);

		Assert.True(apply.Succeeded);
		var expectedNix = Path.Combine(userHome, ".config", "revokecncerts", "revokecncerts.nix");
		Assert.True(File.Exists(expectedNix));
		Assert.Contains(expectedNix, ownership.RestoredPaths);
		Assert.Contains("nixos-rebuild switch", apply.Notes ?? "", StringComparison.Ordinal);
		Assert.Contains("imports", apply.Notes ?? "", StringComparison.Ordinal);

		// Before nixos-rebuild switch: revokedRoot is still in /etc/ssl/certs/ca-bundle.crt -> Drifted!
		var beforeRebuild = adapter.Verify(userInstance, desired);
		Assert.Equal(VerifyStatus.Drifted, beforeRebuild.Status);
		Assert.Single(beforeRebuild.MissingSha256);

		// Simulate nixos-rebuild switch removing revokedRoot from ca-bundle.crt -> PartiallyProtected (cross-signed still uncovered)!
		File.WriteAllText(bundlePath, trustedRoot.Pem, new UTF8Encoding(false));
		var afterRebuild = adapter.Verify(userInstance, desired);
		Assert.Equal(VerifyStatus.PartiallyProtected, afterRebuild.Status);
		Assert.Empty(afterRebuild.MissingSha256);
		Assert.Single(afterRebuild.UnsupportedSha256);
	}

	[Fact]
	public void LinuxOsAdapterOnDebianReportsPartiallyProtectedWhenIntermediateExists() {
		var rootFs = Path.Combine(_tempRoot, "debian-adapter");
		var shareDir = Path.Combine(rootFs, "usr", "share", "ca-certificates", "mozilla");
		Directory.CreateDirectory(shareDir);
		Directory.CreateDirectory(Path.Combine(rootFs, "etc"));

		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var foreign = EphemeralCertFactory.CreateRootCa("CN=Foreign, C=US");
		using var crossKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var cnInter = EphemeralCertFactory.CreateCrossSignedCa("CN=CN Inter, C=CN", crossKey, foreign.Certificate);

		File.WriteAllText(Path.Combine(shareDir, "cn_root.crt"), cnRoot.Pem, new UTF8Encoding(false));
		File.WriteAllText(Path.Combine(rootFs, "etc", "ca-certificates.conf"), "mozilla/cn_root.crt\n", new UTF8Encoding(false));

		var engine = new LinuxPkiEngine(new LinuxPkiEngineTests.RecordingProcessRunner(), NoOpFileOwnershipRestorer.Instance, rootFs);
		var adapter = new LinuxOsAdapter(engine);

		Assert.Equal(TrustStoreModel.PositiveTrustOnly, adapter.TrustStoreModel);
		var instance = Assert.Single(adapter.Detect(TargetScope.System));

		var rootLoaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate));
		var interLoaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-inter", "CN Inter", "CFCA", cnInter, CertRegion.Cn, CertCategory.IntermediateCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cnInter.Certificate));
		var desired = new List<LoadedCertEntry> { rootLoaded, interLoaded };

		var owned = AdapterLedgerEntry.Empty(adapter.Id, instance.InstanceId);
		var plan = adapter.Plan(instance, desired, owned);
		Assert.Single(plan.ToAddSha256);
		Assert.Single(plan.UnsupportedSha256);

		var apply = adapter.Apply(
			plan,
			desired.ToDictionary(static x => x.Metadata.Sha256, StringComparer.OrdinalIgnoreCase),
			new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance),
			Path.Combine(_tempRoot, "base"),
			owned);
		Assert.True(apply.Succeeded);

		var verify = adapter.Verify(instance, desired);
		Assert.Equal(VerifyStatus.PartiallyProtected, verify.Status);
		Assert.Single(verify.UnsupportedSha256);

		// Cross-verification: if extracted /etc/ssl/certs/ca-certificates.crt still contains cnRoot (e.g. /usr/local/share bypass or unrefreshed), Verify MUST report Drifted!
		var extractedBundleDir = Path.Combine(rootFs, "etc", "ssl", "certs");
		Directory.CreateDirectory(extractedBundleDir);
		var extractedBundlePath = Path.Combine(extractedBundleDir, "ca-certificates.crt");
		File.WriteAllText(extractedBundlePath, foreign.Pem + cnRoot.Pem, new UTF8Encoding(false));

		var driftedVerify = adapter.Verify(instance, desired);
		Assert.Equal(VerifyStatus.Drifted, driftedVerify.Status);
		Assert.Contains(cnRoot.Sha256, driftedVerify.MissingSha256);
		Assert.Contains("ca-certificates.crt", driftedVerify.Reason ?? "", StringComparison.Ordinal);

		// Once extracted bundle no longer contains cnRoot -> PartiallyProtected again!
		File.WriteAllText(extractedBundlePath, foreign.Pem, new UTF8Encoding(false));
		var cleanVerify = adapter.Verify(instance, desired);
		Assert.Equal(VerifyStatus.PartiallyProtected, cleanVerify.Status);
	}

	[Fact]
	public void LinuxOsAdapterOnP11KitCrossVerifiesExtractedTlsBundle() {
		var rootFs = Path.Combine(_tempRoot, "p11kit-adapter");
		Directory.CreateDirectory(Path.Combine(rootFs, "etc", "pki", "ca-trust", "source", "blacklist"));
		var extractedDir = Path.Combine(rootFs, "etc", "pki", "ca-trust", "extracted", "pem");
		Directory.CreateDirectory(extractedDir);

		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var trusted = EphemeralCertFactory.CreateRootCa("CN=Trusted Root, C=US");
		var extractedBundle = Path.Combine(extractedDir, "tls-ca-bundle.pem");
		File.WriteAllText(extractedBundle, trusted.Pem + cnRoot.Pem, new UTF8Encoding(false));

		var engine = new LinuxPkiEngine(new LinuxPkiEngineTests.RecordingProcessRunner(), NoOpFileOwnershipRestorer.Instance, rootFs);
		var adapter = new LinuxOsAdapter(engine);
		var instance = Assert.Single(adapter.Detect(TargetScope.System));

		var rootLoaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", cnRoot, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cnRoot.Certificate));
		var desired = new List<LoadedCertEntry> { rootLoaded };

		var owned = AdapterLedgerEntry.Empty(adapter.Id, instance.InstanceId);
		var apply = adapter.Apply(
			adapter.Plan(instance, desired, owned),
			desired.ToDictionary(static x => x.Metadata.Sha256, StringComparer.OrdinalIgnoreCase),
			new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance),
			Path.Combine(_tempRoot, "base-p11"),
			owned);
		Assert.True(apply.Succeeded);

		// Blacklist file written, but simulated update-ca-trust did not remove cnRoot from tls-ca-bundle.pem -> Drifted!
		var beforeExtract = adapter.Verify(instance, desired);
		Assert.Equal(VerifyStatus.Drifted, beforeExtract.Status);
		Assert.Contains(cnRoot.Sha256, beforeExtract.MissingSha256);

		// Once tls-ca-bundle.pem is refreshed -> Protected!
		File.WriteAllText(extractedBundle, trusted.Pem, new UTF8Encoding(false));
		var afterExtract = adapter.Verify(instance, desired);
		Assert.Equal(VerifyStatus.Protected, afterExtract.Status);
		Assert.Empty(afterExtract.MissingSha256);
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed class RecordingOwnershipRestorer : IFileOwnershipRestorer {
		public List<string> RestoredPaths { get; } = [];
		public void RestoreUserOwnershipIfSudo(string path) => RestoredPaths.Add(path);
	}
}