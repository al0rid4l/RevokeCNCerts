using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Jvm;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Engines;

public sealed class JvmCacertsEngineTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_JvmTests_" + Guid.NewGuid().ToString("N"));

	public JvmCacertsEngineTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void JksKeyStoreRoundTripsAndDetectsIntegrityTampering() {
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=Test CN Root, O=CFCA, C=CN");
		var usRoot = EphemeralCertFactory.CreateRootCa("CN=Test Legit Root, O=ISRG, C=US");

		var ks = new JksKeyStore(trustedCerts: [
			new JksTrustedCertEntry("cn-cfca", 1700000000000L, "X.509", cnRoot.RawDer),
			new JksTrustedCertEntry("isrg-root", 1700000001000L, "X.509", usRoot.RawDer)
		]);

		var raw = ks.Serialize("changeit");
		var parsed = JksKeyStore.Parse(raw, "changeit");
		Assert.Equal(2, parsed.TrustedCerts.Count);
		Assert.Equal("cn-cfca", parsed.TrustedCerts[0].Alias);
		Assert.Equal(cnRoot.RawDer, parsed.TrustedCerts[0].RawDer);
		Assert.Equal("isrg-root", parsed.TrustedCerts[1].Alias);

		// Flip one byte -> integrity SHA-1 check must fail closed.
		raw[10] ^= 0xFF;
		Assert.Throws<AdapterOperationException>(() => JksKeyStore.Parse(raw, "changeit"));
	}

	[Fact]
	public void JvmCacertsEngineArchivesRemovesReimportsAndRestoresJksCleanly() {
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=Test CN Root, O=CFCA, C=CN");
		var usRoot = EphemeralCertFactory.CreateRootCa("CN=Test Legit Root, O=ISRG, C=US");

		var cacertsPath = Path.Combine(_tempRoot, "jdk-jks", "lib", "security", "cacerts");
		Directory.CreateDirectory(Path.GetDirectoryName(cacertsPath)!);
		var initialJks = new JksKeyStore(trustedCerts: [
			new JksTrustedCertEntry("cn-cfca [jdk]", 1700000000000L, "X.509", cnRoot.RawDer),
			new JksTrustedCertEntry("isrgrootx1 [jdk]", 1700000001000L, "X.509", usRoot.RawDer)
		]);
		File.WriteAllBytes(cacertsPath, initialJks.Serialize());

		var ownership = new RecordingOwnershipRestorer();
		var engine = new JvmCacertsEngine(new NoOpProcessRunner(), ownership);
		var backup = new BaselineBackupManager(ownership);
		var baselineDir = Path.Combine(_tempRoot, "baseline");

		// 1. Remove CN root -> archives original DER + alias, preserves ISRG root.
		var outcome = engine.ApplyChanges(
			cacertsPath,
			new HashSet<string>(StringComparer.OrdinalIgnoreCase) { cnRoot.Sha256 },
			[],
			backup,
			baselineDir,
			"runtime-jvm",
			isUserScope: true);

		Assert.Equal([cnRoot.Sha256], outcome.RemovedSha256);
		Assert.Single(outcome.NewlyArchived);
		Assert.Equal("cn-cfca [jdk]", outcome.NewlyArchived[0].Alias);
		Assert.Equal(cnRoot.Base64Der, outcome.NewlyArchived[0].Base64Der);
		Assert.Contains(cacertsPath, ownership.Paths);

		var afterApply = engine.ListTrustedCerts(cacertsPath);
		Assert.Single(afterApply);
		Assert.Equal(usRoot.Sha256, afterApply[0].Sha256);

		// 2. Logical restore re-imports archived CN root under original alias!
		var owned = new AdapterLedgerEntry("runtime-jvm", cacertsPath, outcome.RemovedSha256, outcome.NewlyArchived, TargetScope.User);
		engine.Restore(cacertsPath, owned, backup, baselineDir, rawBaseline: false, force: false, isUserScope: true);

		var afterRestore = engine.ListTrustedCerts(cacertsPath);
		Assert.Equal(2, afterRestore.Count);
		var restoredCn = Assert.Single(afterRestore, c => c.Sha256 == cnRoot.Sha256);
		Assert.Equal("cn-cfca [jdk]", restoredCn.Alias);
		Assert.Equal(cnRoot.RawDer, restoredCn.RawDer);
	}

	[Fact]
	public void RealKeytoolAcceptsJksAndPerformsStagedPkcs12RoundTripWhenAvailable() {
		var realKeytool = FindHostKeytool();
		if (realKeytool is null) {
			return;
		}

		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=Live Keytool CN Root, O=CFCA, C=CN");
		var usRoot = EphemeralCertFactory.CreateRootCa("CN=Live Keytool US Root, O=ISRG, C=US");

		// 1. Verify real OpenJDK keytool accepts our pure-managed JksKeyStore byte-for-byte!
		var jksPath = Path.Combine(_tempRoot, "real-verify.jks");
		var jks = new JksKeyStore(trustedCerts: [
			new JksTrustedCertEntry("cn-root", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), "X.509", cnRoot.RawDer),
			new JksTrustedCertEntry("us-root", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), "X.509", usRoot.RawDer)
		]);
		File.WriteAllBytes(jksPath, jks.Serialize());

		var listRes = ProcessRunner.Instance.Run(realKeytool, ["-J-Duser.language=en", "-J-Duser.country=US", "-list", "-keystore", jksPath, "-storepass", "changeit"]);
		Assert.Equal(0, listRes.ExitCode);
		Assert.Contains("cn-root", listRes.StdOut, StringComparison.OrdinalIgnoreCase);
		Assert.Contains("us-root", listRes.StdOut, StringComparison.OrdinalIgnoreCase);

		// 2. Build a synthetic JDK directory layout with real PKCS#12 cacerts + sibling keytool wrapper/copy.
		var fakeJdk = Path.Combine(_tempRoot, "fake-jdk-p12");
		var binDir = Path.Combine(fakeJdk, "bin");
		var secDir = Path.Combine(fakeJdk, "lib", "security");
		Directory.CreateDirectory(binDir);
		Directory.CreateDirectory(secDir);
		var p12Path = Path.Combine(secDir, "cacerts");

		var cnCer = Path.Combine(_tempRoot, "cn.cer");
		var usCer = Path.Combine(_tempRoot, "us.cer");
		File.WriteAllBytes(cnCer, cnRoot.RawDer);
		File.WriteAllBytes(usCer, usRoot.RawDer);

		var imp1 = ProcessRunner.Instance.Run(realKeytool, ["-importcert", "-noprompt", "-trustcacerts", "-storetype", "PKCS12", "-alias", "cn-root", "-file", cnCer, "-keystore", p12Path, "-storepass", "changeit"]);
		var imp2 = ProcessRunner.Instance.Run(realKeytool, ["-importcert", "-noprompt", "-trustcacerts", "-storetype", "PKCS12", "-alias", "us-root", "-file", usCer, "-keystore", p12Path, "-storepass", "changeit"]);
		Assert.Equal(0, imp1.ExitCode);
		Assert.Equal(0, imp2.ExitCode);

		// Redirect sibling keytool calls to the real host keytool via a thin runner.
		var runner = new RealKeytoolRedirectRunner(realKeytool);
		var dummySibling = Path.Combine(binDir, OperatingSystem.IsWindows() ? "keytool.exe" : "keytool");
		File.WriteAllBytes(dummySibling, []);

		var engine = new JvmCacertsEngine(runner, NoOpFileOwnershipRestorer.Instance);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var baselineDir = Path.Combine(_tempRoot, "base-p12");

		var listed = engine.ListTrustedCerts(p12Path);
		Assert.Equal(2, listed.Count);

		var outcome = engine.ApplyChanges(
			p12Path,
			new HashSet<string>(StringComparer.OrdinalIgnoreCase) { cnRoot.Sha256 },
			[],
			backup,
			baselineDir,
			"runtime-jvm",
			isUserScope: true);
		Assert.Equal([cnRoot.Sha256], outcome.RemovedSha256);
		Assert.Single(engine.ListTrustedCerts(p12Path));

		// Restore re-imports CN root back into PKCS#12 cacerts cleanly!
		var owned = new AdapterLedgerEntry("runtime-jvm", p12Path, outcome.RemovedSha256, outcome.NewlyArchived, TargetScope.User);
		engine.Restore(p12Path, owned, backup, baselineDir, rawBaseline: false, force: false, isUserScope: true);
		Assert.Equal(2, engine.ListTrustedCerts(p12Path).Count);
	}

	[Fact]
	public void ParseKeytoolListRfcExcludesPrivateKeyEntryChains() {
		var privLeaf = EphemeralCertFactory.CreateRootCa("CN=User Private Key Leaf, C=US");
		var trustedCa = EphemeralCertFactory.CreateRootCa("CN=Trusted Root CA, C=CN");

		var rfcOutput = $"""
			Alias name: my-tls-key
			Creation date: Dec 8, 2026
			Entry type: PrivateKeyEntry
			Certificate chain length: 1
			Certificate[1]:
			{privLeaf.Pem}
			*******************************************
			Alias name: cn-ca
			Creation date: Dec 8, 2026
			Entry type: trustedCertEntry
			{trustedCa.Pem}
			""";

		var parsed = JvmCacertsEngine.ParseKeytoolListRfc(rfcOutput);
		var single = Assert.Single(parsed);
		Assert.Equal("cn-ca", single.Alias);
		Assert.Equal(trustedCa.Sha256, single.Sha256);
	}

	[Fact]
	public void JksReimportAllocatesUniqueAliasOnCollisionAndPreservesPrivateKeys() {
		var cnRoot = EphemeralCertFactory.CreateRootCa("CN=Test CN Root, C=CN");
		var otherCert = EphemeralCertFactory.CreateRootCa("CN=Existing Alias Occupant, C=US");
		var cacertsPath = Path.Combine(_tempRoot, "jks-collision", "lib", "security", "cacerts");
		Directory.CreateDirectory(Path.GetDirectoryName(cacertsPath)!);

		// Pre-populate keystore with a PrivateKeyEntry occupying "cn-alias" and a non-BMP trusted cert alias.
		var ks = new JksKeyStore(
			2,
			[new JksTrustedCertEntry("cert-\U0001F512-key", 1700000000000L, "X.509", otherCert.RawDer)],
			[new JksRawPrivateKeyEntry("cn-alias", 1700000000001L, [1, 2, 3, 4], [("X.509", otherCert.RawDer)])]);
		File.WriteAllBytes(cacertsPath, ks.Serialize());

		var engine = new JvmCacertsEngine(new NoOpProcessRunner(), NoOpFileOwnershipRestorer.Instance);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var arch = new ArchivedCert("cn-alias", cnRoot.Sha256, cnRoot.Base64Der);

		var outcome = engine.ApplyChanges(
			cacertsPath,
			new HashSet<string>(StringComparer.OrdinalIgnoreCase),
			[arch],
			backup,
			Path.Combine(_tempRoot, "base-coll"),
			"runtime-jvm",
			isUserScope: true);

		Assert.Equal([cnRoot.Sha256], outcome.RestoredSha256);
		var reloaded = JksKeyStore.Load(cacertsPath);
		Assert.Single(reloaded.PrivateKeys);
		Assert.Equal("cn-alias", reloaded.PrivateKeys[0].Alias);
		Assert.Equal(2, reloaded.TrustedCerts.Count);
		Assert.Contains(reloaded.TrustedCerts, c => c.Alias == "cn-alias-restored-1" && c.RawDer.SequenceEqual(cnRoot.RawDer));
		Assert.Contains(reloaded.TrustedCerts, c => c.Alias == "cert-\U0001F512-key");
	}

	private static string? FindHostKeytool() {
		var exe = OperatingSystem.IsWindows() ? "keytool.exe" : "keytool";
		var javaHome = Environment.GetEnvironmentVariable("JAVA_HOME");
		if (!string.IsNullOrWhiteSpace(javaHome)) {
			var candidate = Path.Combine(javaHome, "bin", exe);
			if (File.Exists(candidate)) {
				return candidate;
			}
		}

		var pathVar = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
		foreach (var dir in pathVar.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)) {
			var candidate = Path.Combine(dir.Trim(), exe);
			if (File.Exists(candidate)) {
				return candidate;
			}
		}

		return null;
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed class NoOpProcessRunner : IProcessRunner {
		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) => new(1, "", "not-invoked");
	}

	private sealed class RealKeytoolRedirectRunner(string realKeytoolPath) : IProcessRunner {
		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) =>
			ProcessRunner.Instance.Run(realKeytoolPath, args, workingDir);
	}

	private sealed class RecordingOwnershipRestorer : IFileOwnershipRestorer {
		public List<string> Paths { get; } = [];
		public void RestoreUserOwnershipIfSudo(string path) => Paths.Add(path);
	}
}
