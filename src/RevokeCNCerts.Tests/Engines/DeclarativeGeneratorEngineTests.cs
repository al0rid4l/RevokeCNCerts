using System.Text.Json;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Engines.Declarative;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Engines;

public sealed class DeclarativeGeneratorEngineTests {
	[Fact]
	public void GenerateNixOsModuleContainsCacertFilterRootSha256AndChromiumBase64Der() {
		var root = EphemeralCertFactory.CreateRootCa("CN=Test CN Root, C=CN");
		var entry = EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var loaded = new LoadedCertEntry(entry, X509CertificateHelper.FromX509Certificate2(root.Certificate));

		var nix = DeclarativeGeneratorEngine.GenerateNixOsModule([loaded], catalogSerial: 42);

		Assert.Contains("cacert", nix, StringComparison.Ordinal);
		Assert.Contains("serial 42", nix, StringComparison.Ordinal);
		Assert.Contains(root.Sha256, nix, StringComparison.Ordinal);
		Assert.Contains("CADistrustedCertificates", nix, StringComparison.Ordinal);
		Assert.Contains(root.Base64Der, nix, StringComparison.Ordinal);
	}

	[Fact]
	public void GenerateNixOsModuleHasNoUnescapedDoubleSingleQuotesInsideIndentedString() {
		var root = EphemeralCertFactory.CreateRootCa("CN=Test CN Root, C=CN");
		var entry = EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High);
		var loaded = new LoadedCertEntry(entry, X509CertificateHelper.FromX509Certificate2(root.Certificate));

		var nix = DeclarativeGeneratorEngine.GenerateNixOsModule([loaded], catalogSerial: 1);

		var openIdx = nix.IndexOf("''\n", StringComparison.Ordinal);
		var closeIdx = nix.IndexOf("  '';", StringComparison.Ordinal);
		Assert.True(openIdx >= 0 && closeIdx > openIdx);
		var body = nix[(openIdx + 3)..closeIdx];
		Assert.DoesNotContain("''", body, StringComparison.Ordinal);
	}

	[Fact]
	public void GenerateLinuxChromiumPolicyJsonEmitsBase64DerNotSpkiSha256() {
		var root = EphemeralCertFactory.CreateRootCa("CN=Test CN Root, C=CN");
		var cs = EphemeralCertFactory.CreateCodeSigningLeaf("CN=Win CS, C=CN");
		var rootLoaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("cn-root", "CN Root", "CFCA", root, CertRegion.Cn, CertCategory.RootCa, CertSeverity.High),
			X509CertificateHelper.FromX509Certificate2(root.Certificate));
		var csLoaded = new LoadedCertEntry(
			EphemeralCertFactory.CreateEntry("win-cs", "Win CS", "Co", cs, CertRegion.Cn, CertCategory.CodeSigning, CertSeverity.Medium, CodeSigningTier.Intrusive),
			X509CertificateHelper.FromX509Certificate2(cs.Certificate));

		var json = DeclarativeGeneratorEngine.GenerateLinuxChromiumPolicyJson([rootLoaded, csLoaded]);
		using var doc = JsonDocument.Parse(json);
		var list = doc.RootElement.GetProperty("CADistrustedCertificates");

		Assert.Equal(1, list.GetArrayLength());
		Assert.Equal(root.Base64Der, list[0].GetString());
		Assert.DoesNotContain(root.SpkiSha256, json, StringComparison.Ordinal);
	}

	[Fact]
	public void GenerateShellEnvSnippetQuotesValuesSafely() {
		var snippet = DeclarativeGeneratorEngine.GenerateShellEnvSnippet(
			new Dictionary<string, string>(StringComparer.Ordinal) {
				["REQUESTS_CA_BUNDLE"] = "/home/o'neil/ca-bundle.pem",
				["DENO_TLS_CA_STORE"] = "system"
			});

		Assert.Contains("export DENO_TLS_CA_STORE='system'", snippet, StringComparison.Ordinal);
		Assert.Contains("export REQUESTS_CA_BUNDLE='/home/o'\"'\"'neil/ca-bundle.pem'", snippet, StringComparison.Ordinal);
	}
}