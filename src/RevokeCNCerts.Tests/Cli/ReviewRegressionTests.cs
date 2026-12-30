using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

using RevokeCNCerts.Adapters.Os;
using RevokeCNCerts.Cli.Commands;
using RevokeCNCerts.Cli.Composition;
using RevokeCNCerts.Cli.Ui;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Engines.Darwin;
using RevokeCNCerts.Engines.Linux;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Engines.Schedule;
using RevokeCNCerts.Engines.Windows;
using RevokeCNCerts.Tests.Engines;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Cli;

public sealed class ReviewRegressionTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_RevReg_" + Guid.NewGuid().ToString("N"));

	public ReviewRegressionTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public async Task C1RestFetchCatalogHttpClientDownloadsFromRealLoopbackServer() {
		using var listener = new TcpListener(IPAddress.Loopback, 0);
		listener.Start();
		var port = ((IPEndPoint)listener.LocalEndpoint).Port;

		var ct = TestContext.Current.CancellationToken;
		var serveTask = Task.Run(async () => {
			using var client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
			using var stream = client.GetStream();
			var buf = new byte[1024];
			_ = await stream.ReadAsync(buf, ct).ConfigureAwait(false);
			var body = "hello-catalog"u8.ToArray();
			var header = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
			await stream.WriteAsync(header, ct).ConfigureAwait(false);
			await stream.WriteAsync(body, ct).ConfigureAwait(false);
		}, ct);

		var baseUri = new Uri($"http://127.0.0.1:{port}/catalog/");
		using var http = new RestFetchCatalogHttpClient(baseUri, proxyOverride: null);
		var data = await http.GetBytesAsync(new Uri(baseUri, "release-manifest.json"), TestContext.Current.CancellationToken).ConfigureAwait(true);
		await serveTask.ConfigureAwait(true);

		Assert.Equal("hello-catalog", Encoding.UTF8.GetString(data));
	}

	[Fact]
	public void C2BuiltInOfficialPublicKeysAreValidNistP256SpkiKeys() {
		Assert.NotEmpty(CatalogSignatureVerifier.BuiltInOfficialPublicKeys);
		foreach (var (keyId, pem) in CatalogSignatureVerifier.BuiltInOfficialPublicKeys) {
			using var ecdsa = ECDsa.Create();
			ecdsa.ImportFromPem(pem);
			Assert.Equal(256, ecdsa.KeySize);
			Assert.False(string.IsNullOrWhiteSpace(keyId));
		}
	}

	[Fact]
	public void C3UserScopeRestoreRestoresWindowsCurrentUserAndPreservesScheduleOnFailure() {
		var fakeStore = new WindowsStoreEngineTests.InMemoryWindowsCertificateStore();
		var winAdapter = new WindowsOsAdapter(new WindowsStoreEngine(fakeStore, DisallowedOnlyCodeSigningPolicyProvider.Instance));

		var root = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var entry = EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var catDir = Path.Combine(_tempRoot, "cat-c3");
		EphemeralCertFactory.WriteValidCatalogDirectory(catDir, serial: 1, [(entry, root)]);

		var env = CreateEnv([winAdapter], isElevated: false);
		Assert.Equal(ExitCodes.Ok, env.Runner.RunApply(new ApplyCommandOptions {
			CatalogPath = catDir,
			Scope = TargetScope.User,
			Yes = true
		}));

		Assert.Contains(root.Sha256, fakeStore.ListDisallowedSha256(System.Security.Cryptography.X509Certificates.StoreLocation.CurrentUser));

		// Now restore in User scope: MUST remove from CurrentUser and clear ledger!
		Assert.Equal(ExitCodes.Ok, env.Runner.RunRestore(new RestoreCommandOptions { Scope = TargetScope.User }));
		Assert.Empty(fakeStore.ListDisallowedSha256(System.Security.Cryptography.X509Certificates.StoreLocation.CurrentUser));
		Assert.Empty(StateLedgerStore.LoadOrEmpty(env.UserPaths.StateFile).Adapters);
		Assert.Single(env.Schedule.RemoveCalls);
	}

	[Fact]
	public void C4ApplyWithoutYesInNonInteractiveModeRefusesAndWritesNothing() {
		var fakeStore = new WindowsStoreEngineTests.InMemoryWindowsCertificateStore();
		var winAdapter = new WindowsOsAdapter(new WindowsStoreEngine(fakeStore, DisallowedOnlyCodeSigningPolicyProvider.Instance));
		var root = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var entry = EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var catDir = Path.Combine(_tempRoot, "cat-c4");
		EphemeralCertFactory.WriteValidCatalogDirectory(catDir, serial: 1, [(entry, root)]);

		var env = CreateEnv([winAdapter], isElevated: false, isNonInteractive: true);
		var code = env.Runner.RunApply(new ApplyCommandOptions {
			CatalogPath = catDir,
			Scope = TargetScope.User,
			Yes = false
		});

		Assert.Equal(ExitCodes.Error, code);
		Assert.Empty(fakeStore.ListDisallowedSha256(System.Security.Cryptography.X509Certificates.StoreLocation.CurrentUser));
		Assert.False(File.Exists(env.UserPaths.ConfigFile));
	}

	[Fact]
	public async Task I1NonElevatedAllScopeReturnsExitCode3ForDbUpdateScheduleAndApply() {
		var root = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var entry = EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var catDir = Path.Combine(_tempRoot, "cat-i1");
		EphemeralCertFactory.WriteValidCatalogDirectory(catDir, serial: 1, [(entry, root)]);

		var env = CreateEnv([], isElevated: false);
		var dbCode = await env.Runner.RunDbUpdateAsync(new DbUpdateCommandOptions { Scope = TargetScope.All }, TestContext.Current.CancellationToken).ConfigureAwait(true);
		Assert.Equal(ExitCodes.ElevationRequired, dbCode);

		var schedCode = env.Runner.RunSchedule("install", TargetScope.All);
		Assert.Equal(ExitCodes.ElevationRequired, schedCode);

		var applyCode = env.Runner.RunApply(new ApplyCommandOptions { CatalogPath = catDir, Scope = TargetScope.All, Yes = true });
		Assert.Equal(ExitCodes.ElevationRequired, applyCode);
	}

	[Fact]
	public void I4MinimalHandEditedConfigJsonPreservesVerifySignatureTrueAndNonNullDefaults() {
		var cfgPath = Path.Combine(_tempRoot, "minimal-config.json");
		File.WriteAllText(cfgPath, """{"policy":{"preset":"strict"}}""", new UTF8Encoding(false));

		var cfg = ConfigStore.LoadOrDefault(cfgPath);
		Assert.True(cfg.VerifySignature);
		Assert.Equal("strict", cfg.Policy.Preset);
		Assert.False(string.IsNullOrWhiteSpace(cfg.CatalogUrl));
		Assert.NotNull(cfg.Allowlist);
		Assert.NotNull(cfg.DisabledAdapters);
	}

	[Fact]
	public void I3CustomPublicKeyVerifiesAnySelfHostedKeyId() {
		using var customKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		var customPubPem = customKey.ExportSubjectPublicKeyInfoPem();
		var payload = "manifest-payload"u8.ToArray();
		var sig = Convert.ToBase64String(customKey.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));

		// Self-hosted mirror uses its own key_id "mirror-2026" while user only configured customPublicKeyPem!
		CatalogSignatureVerifier.VerifyManifest(
			payload,
			sig,
			keyId: "mirror-2026",
			trustedPublicKeysById: CatalogSignatureVerifier.BuiltInOfficialPublicKeys,
			customPublicKeyPem: customPubPem);
	}

	[Fact]
	public void I5DebianUnchangedDoesNotCreateNullPostApplyBaselineAndMacOsMissingCertRemoveIsIdempotent() {
		// Debian unchanged conf does not create a manifest entry with PostApplySha256 == null.
		var rootFs = Path.Combine(_tempRoot, "deb-i5");
		Directory.CreateDirectory(Path.Combine(rootFs, "etc"));
		Directory.CreateDirectory(Path.Combine(rootFs, "usr", "share", "ca-certificates", "mozilla"));
		File.WriteAllText(Path.Combine(rootFs, "etc", "ca-certificates.conf"), "mozilla/other.crt\n", new UTF8Encoding(false));

		var engine = new LinuxPkiEngine(new FakeRunner(0, "", ""), NoOpFileOwnershipRestorer.Instance, rootFs);
		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var baselineDir = Path.Combine(_tempRoot, "base-i5");
		var added = engine.ApplyDebianExclusions([new string('a', 64)], [], backup, baselineDir);
		Assert.Empty(added);
		Assert.Empty(BaselineBackupManager.LoadManifest(baselineDir).Files);

		// macOS remove-trusted-cert returning "could not be found" is treated as idempotent (does not abort restore).
		var macEngine = new MacOsTrustEngine(new FakeRunner(1, "", "SecTrustSettingsRemoveTrustSettings: The specified item could not be found in the keychain."));
		var cert = EphemeralCertFactory.CreateRootCa("CN=Gone, C=CN");
		macEngine.RemoveDeniedCertificate(cert.RawDer);
	}

	[Fact]
	public void I6AndI7WizardPresetDefaultsDoNotDegradeStrictAndNixOsReceivesCatalogSerial() {
		var strictModel = WizardSelectionModel.ForPreset("strict");
		Assert.True(strictModel.IncludeHkMo);
		Assert.True(strictModel.IncludeLocalCa);
		Assert.Equal(CodeSigningMode.All, strictModel.CodeSigning);
		var strictPolicy = strictModel.ToDesiredPolicy();
		Assert.Equal("strict", strictPolicy.Preset);
		Assert.Null(strictPolicy.IncludeHkMo);
		Assert.Null(strictPolicy.IncludeLocalCa);
		Assert.Null(strictPolicy.CodeSigning);

		var caOnlyModel = WizardSelectionModel.ForPreset("ca-only");
		Assert.Equal(CodeSigningMode.None, caOnlyModel.CodeSigning);
		var caOnlyPolicy = caOnlyModel.ToDesiredPolicy();
		Assert.Equal("ca-only", caOnlyPolicy.Preset);
		Assert.Null(caOnlyPolicy.CodeSigning);

		// NixOS Apply writes real catalog serial into header comment.
		var nixFs = Path.Combine(_tempRoot, "nix-i7");
		Directory.CreateDirectory(Path.Combine(nixFs, "etc", "ssl", "certs"));
		File.WriteAllText(Path.Combine(nixFs, "etc", "NIXOS"), "");
		var root = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var entry = EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var catDir = Path.Combine(_tempRoot, "cat-i7");
		EphemeralCertFactory.WriteValidCatalogDirectory(catDir, serial: 77, [(entry, root)]);
		var catalog = CatalogLoader.LoadAndVerify(catDir);

		var nixAdapter = new NixOsAdapter(NoOpFileOwnershipRestorer.Instance, nixFs, Path.Combine(_tempRoot, "home-i7"));
		var orch = new RevocationOrchestrator([nixAdapter], new FakePriv(false), new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance), "linux");
		var summary = orch.Apply(catalog, DesiredPolicy.Default, AllowlistConfig.Empty, TargetScope.User, OwnedLedger.Empty, Path.Combine(_tempRoot, "base-i7"));
		Assert.False(summary.HasFailures);
		var nixText = File.ReadAllText(Path.Combine(_tempRoot, "home-i7", ".config", "revokecncerts", "revokecncerts.nix"), Encoding.UTF8);
		Assert.Contains("catalog serial 77", nixText, StringComparison.Ordinal);
	}

	[Fact]
	public void I9LinuxPkiDetectsOpenSuseAndRejectsEmptyP11KitFile() {
		var suseFs = Path.Combine(_tempRoot, "suse-i9");
		var suseDir = Path.Combine(suseFs, "etc", "pki", "trust", "blacklist");
		Directory.CreateDirectory(suseDir);

		var fakeSha = new string('a', 64);
		File.WriteAllText(Path.Combine(suseDir, "revokecncerts-" + fakeSha + ".p11-kit"), "", new UTF8Encoding(false));

		var engine = new LinuxPkiEngine(new FakeRunner(0, "", ""), NoOpFileOwnershipRestorer.Instance, suseFs);
		Assert.Equal(LinuxDistroTrustKind.P11KitOpenSuse, engine.DetectDistroTrustKind());
		Assert.DoesNotContain(fakeSha, engine.ListP11KitBlockedSha256(LinuxDistroTrustKind.P11KitOpenSuse));
	}

	[Fact]
	public void I10CorruptConfigJsonReturnsExitCode1InsteadOfCrashing() {
		var env = CreateEnv([], isElevated: false);
		Directory.CreateDirectory(Path.GetDirectoryName(env.UserPaths.ConfigFile)!);
		File.WriteAllText(env.UserPaths.ConfigFile, "{ broken json", new UTF8Encoding(false));

		var code = env.Runner.RunPlan(new PolicyCommandOptions { Scope = TargetScope.User });
		Assert.Equal(ExitCodes.Error, code);
	}

	private Env CreateEnv(IReadOnlyList<ITargetAdapter> adapters, bool isElevated, bool isNonInteractive = false) {
		var sysDir = Path.Combine(_tempRoot, "sys-" + Guid.NewGuid().ToString("N"));
		var usrDir = Path.Combine(_tempRoot, "usr-" + Guid.NewGuid().ToString("N"));
		var sysPaths = new ScopedPaths(Path.Combine(sysDir, "config.json"), sysDir, Path.Combine(sysDir, "state.json"), Path.Combine(sysDir, "baseline"), Path.Combine(sysDir, "catalog"), Path.Combine(sysDir, "ca-bundle.pem"));
		var usrPaths = new ScopedPaths(Path.Combine(usrDir, "config.json"), usrDir, Path.Combine(usrDir, "state.json"), Path.Combine(usrDir, "baseline"), Path.Combine(usrDir, "catalog"), Path.Combine(usrDir, "ca-bundle.pem"));

		var ownership = NoOpFileOwnershipRestorer.Instance;
		var priv = new FakePriv(isElevated);
		var sched = new FakeSched();
		var orch = new RevocationOrchestrator(adapters, priv, new BaselineBackupManager(ownership), "windows");
		var services = new AppServices(
			orch,
			new ConfigStore(ownership),
			new StateLedgerStore(ownership),
			new CaBundleEngine(ownership),
			sched,
			priv,
			static (_, _) => throw new InvalidOperationException(),
			sysPaths,
			usrPaths,
			Path.Combine(_tempRoot, "bin-cat"),
			"windows");
		var runner = new CommandRunner(services, new StringWriter(), new StringWriter(), isNonInteractive: isNonInteractive);
		return new Env(runner, sysPaths, usrPaths, sched);
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed record Env(CommandRunner Runner, ScopedPaths SystemPaths, ScopedPaths UserPaths, FakeSched Schedule);
	private sealed class FakePriv(bool elevated) : IPrivilegeChecker { public bool IsElevated() => elevated; }
	private sealed class FakeRunner(int code, string stdout, string stderr) : IProcessRunner {
		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) => new(code, stdout, stderr);
	}

	private sealed class FakeSched : IScheduleEngine {
		public List<TargetScope> RemoveCalls { get; } = [];
		public ScheduleStatus Install(string executablePath, TargetScope scope) => new(true, "fake", null);
		public ScheduleStatus Remove(TargetScope scope) { RemoveCalls.Add(scope); return new(false, "fake", null); }
		public ScheduleStatus GetStatus(TargetScope scope) => new(false, "fake", null);
	}
}