using RevokeCNCerts.Adapters.Os;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Darwin;
using RevokeCNCerts.Engines.Process;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Engines;

public sealed class MacOsTrustEngineTests {
	[Fact]
	public void ParseDeniedCertHashesExtractsOnlyDenyEntries() {
		const string plist = """
			<?xml version="1.0" encoding="UTF-8"?>
			<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
			<plist version="1.0">
			<dict>
				<key>trustList</key>
				<dict>
					<key>AABBCCDDEEFF00112233445566778899AABBCCDD</key>
					<dict>
						<key>trustSettings</key>
						<array>
							<dict>
								<key>kSecTrustSettingsResult</key>
								<integer>3</integer>
							</dict>
						</array>
					</dict>
					<key>1111222233334444555566667777888899990000</key>
					<dict>
						<key>trustSettings</key>
						<array>
							<dict>
								<key>kSecTrustSettingsResult</key>
								<integer>1</integer>
							</dict>
						</array>
					</dict>
				</dict>
			</dict>
			</plist>
			""";

		var denied = MacOsTrustEngine.ParseDeniedCertHashesFromTrustSettingsPlist(plist);
		Assert.Single(denied);
		Assert.Contains("aabbccddeeff00112233445566778899aabbccdd", denied);
	}

	[Fact]
	public void MergeManagedPlistPreservesUnrelatedKeys() {
		const string existing = """
			<?xml version="1.0" encoding="UTF-8"?>
			<plist version="1.0">
			<dict>
				<key>HomepageLocation</key>
				<string>https://example.org</string>
				<key>CADistrustedCertificates</key>
				<array>
					<string>OLD</string>
				</array>
			</dict>
			</plist>
			""";

		var merged = MacOsTrustEngine.MergeManagedPlist(existing, "CADistrustedCertificates", ["CERT_A", "CERT_B"]);
		Assert.Contains("HomepageLocation", merged, StringComparison.Ordinal);
		Assert.Contains("https://example.org", merged, StringComparison.Ordinal);
		Assert.Contains("CERT_A", merged, StringComparison.Ordinal);
		Assert.Contains("CERT_B", merged, StringComparison.Ordinal);
		Assert.DoesNotContain("OLD", merged, StringComparison.Ordinal);
	}

	[Fact]
	public void MacOsOsAdapterAddsVerifiesAndRestoresUsingSecurityCli() {
		var cert = EphemeralCertFactory.CreateRootCa("CN=CN Root, C=CN");
		var loaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", cert, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(cert.Certificate));

		var runner = new FakeSecurityProcessRunner();
		var engine = new MacOsTrustEngine(runner);
		var adapter = new MacOsOsAdapter(engine);

		var instance = Assert.Single(adapter.Detect(TargetScope.System));
		var owned = AdapterLedgerEntry.Empty(adapter.Id, instance.InstanceId);

		var plan = adapter.Plan(instance, [loaded], owned);
		Assert.Single(plan.ToAddSha256);

		var backup = new BaselineBackupManager(NoOpFileOwnershipRestorer.Instance);
		var apply = adapter.Apply(
			plan,
			new Dictionary<string, LoadedCertEntry>(StringComparer.OrdinalIgnoreCase) { [cert.Sha256] = loaded },
			backup,
			Path.GetTempPath(),
			owned);

		Assert.True(apply.Succeeded);
		Assert.Single(apply.AddedSha256);
		Assert.Single(apply.ArchivedCerts);
		Assert.Contains(runner.Calls, static c => c.Args.Contains("add-trusted-cert") && c.Args.Contains("deny"));

		runner.DeniedSha1.Add(cert.Sha1.ToUpperInvariant());
		var verify = adapter.Verify(instance, [loaded]);
		Assert.Equal(VerifyStatus.Protected, verify.Status);

		var updatedOwned = new AdapterLedgerEntry(adapter.Id, instance.InstanceId, apply.AddedSha256, apply.ArchivedCerts);
		adapter.Restore(instance, updatedOwned, backup, Path.GetTempPath(), rawBaseline: false, force: false);
		Assert.Contains(runner.Calls, static c => c.Args.Contains("remove-trusted-cert"));
	}

	private sealed class FakeSecurityProcessRunner : IProcessRunner {
		public List<(string FileName, IReadOnlyList<string> Args)> Calls { get; } = [];
		public HashSet<string> DeniedSha1 { get; } = new(StringComparer.OrdinalIgnoreCase);

		public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) {
			Calls.Add((fileName, args));
			if (args.Count >= 3 && string.Equals(args[0], "trust-settings-export", StringComparison.Ordinal)) {
				var outPath = args[2];
				var entriesXml = string.Concat(DeniedSha1.Select(static h =>
					$"<key>{h}</key><dict><key>trustSettings</key><array><dict><key>kSecTrustSettingsResult</key><integer>3</integer></dict></array></dict>"));
				File.WriteAllText(outPath, $"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>trustList</key><dict>{entriesXml}</dict></dict></plist>");
			}

			return new ProcessResult(0, "", "");
		}
	}
}