using System.Text;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Linux;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Engines;

public sealed class LinuxPkiEngineTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_LinuxPki_" + Guid.NewGuid().ToString("N"));

	public LinuxPkiEngineTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void P11KitModeWritesDistrustWithPublicKeyInfoAndPreservesUnownedFiles() {
		var rootFs = Path.Combine(_tempRoot, "fedora");
		var blacklistDir = Path.Combine(rootFs, "etc", "pki", "ca-trust", "source", "blacklist");
		Directory.CreateDirectory(blacklistDir);

		var unownedFile = Path.Combine(blacklistDir, "custom-admin.pem");
		File.WriteAllText(unownedFile, "# admin owned\n", new UTF8Encoding(false));

		var cert = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", cert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cert.Certificate));

		var runner = new RecordingProcessRunner();
		var engine = new LinuxPkiEngine(runner, NoOpFileOwnershipRestorer.Instance, rootFs);

		Assert.Equal(LinuxDistroTrustKind.P11KitRedHat, engine.DetectDistroTrustKind());

		engine.WriteP11KitDistrust(loaded);
		engine.RefreshTrustStore(LinuxDistroTrustKind.P11KitRedHat);

		var writtenFile = Path.Combine(blacklistDir, "revokecncerts-" + cert.Sha256 + ".p11-kit");
		Assert.True(File.Exists(writtenFile));
		var content = File.ReadAllText(writtenFile, Encoding.UTF8);
		Assert.Contains("x-distrusted: true", content, StringComparison.Ordinal);
		Assert.Contains("public-key-info:", content, StringComparison.Ordinal);
		Assert.Contains("-----BEGIN CERTIFICATE-----", content, StringComparison.Ordinal);
		Assert.Contains(runner.Calls, static c => string.Equals(c.FileName, "update-ca-trust", StringComparison.Ordinal));

		var listed = engine.ListP11KitBlockedSha256(LinuxDistroTrustKind.P11KitRedHat);
		Assert.Contains(cert.Sha256, listed);

		engine.RemoveP11KitDistrust(LinuxDistroTrustKind.P11KitRedHat, cert.Sha256);
		Assert.False(File.Exists(writtenFile));
		Assert.True(File.Exists(unownedFile));
	}

	[Fact]
	public void DebianModeTogglesOnlyTargetRootsPreservesAptUpdatesAndBacksUpConf() {
		var rootFs = Path.Combine(_tempRoot, "debian");
		var shareDir = Path.Combine(rootFs, "usr", "share", "ca-certificates", "mozilla");
		Directory.CreateDirectory(shareDir);
		Directory.CreateDirectory(Path.Combine(rootFs, "etc"));

		var targetRoot = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var trustedRoot = EphemeralCertFactory.CreateRootCa("CN=Trusted Root, C=US");
		var preExcludedRoot = EphemeralCertFactory.CreateRootCa("CN=PreExcluded, C=XX");

		File.WriteAllText(Path.Combine(shareDir, "cn_root.crt"), targetRoot.Pem, new UTF8Encoding(false));
		File.WriteAllText(Path.Combine(shareDir, "trusted.crt"), trustedRoot.Pem, new UTF8Encoding(false));
		File.WriteAllText(Path.Combine(shareDir, "pre_excl.crt"), preExcludedRoot.Pem, new UTF8Encoding(false));

		var confPath = Path.Combine(rootFs, "etc", "ca-certificates.conf");
		File.WriteAllText(confPath, "mozilla/trusted.crt\nmozilla/cn_root.crt\n!mozilla/pre_excl.crt\n", new UTF8Encoding(false));

		var runner = new RecordingProcessRunner();
		var engine = new LinuxPkiEngine(runner, NoOpFileOwnershipRestorer.Instance, rootFs);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var baselineDir = Path.Combine(_tempRoot, "baseline");

		Assert.Equal(LinuxDistroTrustKind.DebianCaCertificates, engine.DetectDistroTrustKind());

		var added = engine.ApplyDebianExclusions([targetRoot.Sha256], [], backup, baselineDir);
		Assert.Single(added);
		Assert.Contains(runner.Calls, static c => string.Equals(c.FileName, "update-ca-certificates", StringComparison.Ordinal));

		var afterApply = File.ReadAllText(confPath, Encoding.UTF8);
		Assert.Contains("!mozilla/cn_root.crt", afterApply, StringComparison.Ordinal);
		Assert.Contains("mozilla/trusted.crt", afterApply, StringComparison.Ordinal);
		Assert.Contains("!mozilla/pre_excl.crt", afterApply, StringComparison.Ordinal);

		// Simulate apt upgrade appending a brand new root cert line after apply.
		File.AppendAllText(confPath, "mozilla/new_apt_root.crt\n", new UTF8Encoding(false));

		// Logical restore re-enables only owned cn_root.crt, preserving pre_excl.crt and new_apt_root.crt!
		engine.RestoreDebianExclusions([targetRoot.Sha256], backup, baselineDir, rawBaseline: false, force: false);
		var afterRestore = File.ReadAllText(confPath, Encoding.UTF8);
		Assert.DoesNotContain("!mozilla/cn_root.crt", afterRestore, StringComparison.Ordinal);
		Assert.Contains("\nmozilla/cn_root.crt\n", "\n" + afterRestore, StringComparison.Ordinal);
		Assert.Contains("!mozilla/pre_excl.crt", afterRestore, StringComparison.Ordinal);
		Assert.Contains("mozilla/new_apt_root.crt", afterRestore, StringComparison.Ordinal);
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	internal sealed class RecordingProcessRunner : IProcessRunner {
		public List<(string FileName, IReadOnlyList<string> Args)> Calls { get; } = [];

		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) {
			Calls.Add((fileName, args));
			return new ProcessResult(0, "", "");
		}
	}
}