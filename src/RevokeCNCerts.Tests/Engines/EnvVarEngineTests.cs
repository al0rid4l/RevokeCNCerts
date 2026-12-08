using System.Text;

using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.EnvVars;

using Xunit;

namespace RevokeCNCerts.Tests.Engines;

public sealed class EnvVarEngineTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_EnvTests_" + Guid.NewGuid().ToString("N"));

	public EnvVarEngineTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void EnvVarEnginePreservesExistingNodeOptionsFlagsAcrossMergeAndRemoval() {
		var store = new InMemoryEnvironmentStore();
		store.SetValue("NODE_OPTIONS", "--max-old-space-size=4096 --dns-result-order=ipv4first", TargetScope.User);
		var engine = new EnvVarEngine(store);

		Assert.True(engine.EnsureTokenInVar("NODE_OPTIONS", "--use-openssl-ca", TargetScope.User));
		Assert.False(engine.EnsureTokenInVar("NODE_OPTIONS", "--use-openssl-ca", TargetScope.User));
		Assert.Equal("--max-old-space-size=4096 --dns-result-order=ipv4first --use-openssl-ca", engine.GetEffectiveValue("NODE_OPTIONS", TargetScope.User));

		Assert.True(engine.RemoveTokenFromVar("NODE_OPTIONS", "--use-openssl-ca", TargetScope.User));
		Assert.Equal("--max-old-space-size=4096 --dns-result-order=ipv4first", engine.GetEffectiveValue("NODE_OPTIONS", TargetScope.User));
	}

	[Fact]
	public void EnvVarEngineRemoveIfMatchingDoesNotClobberUserModifiedValue() {
		var store = new InMemoryEnvironmentStore();
		var engine = new EnvVarEngine(store);

		engine.SetManagedVar("REQUESTS_CA_BUNDLE", "/managed/ca-bundle.pem", TargetScope.User);
		store.SetValue("REQUESTS_CA_BUNDLE", "/corp/custom.pem", TargetScope.User);

		engine.RemoveManagedVarIfMatching("REQUESTS_CA_BUNDLE", "/managed/ca-bundle.pem", TargetScope.User);
		Assert.Equal("/corp/custom.pem", engine.GetEffectiveValue("REQUESTS_CA_BUNDLE", TargetScope.User));
	}

	[Fact]
	public void UnixShellEnvironmentStoreWritesFencedRcHooksAndCleansUpCompletely() {
		var fakeHome = Path.Combine(_tempRoot, "home", "bob");
		var sysProfileD = Path.Combine(_tempRoot, "etc", "profile.d");
		Directory.CreateDirectory(fakeHome);
		Directory.CreateDirectory(Path.Combine(fakeHome, ".config", "fish"));
		var bashrc = Path.Combine(fakeHome, ".bashrc");
		File.WriteAllText(bashrc, "export EDITOR=vim\n", new UTF8Encoding(false));

		var ownership = new RecordingOwnershipRestorer();
		var store = new UnixShellEnvironmentStore(ownership, userHomeOverride: fakeHome, systemProfileDirOverride: sysProfileD);
		var engine = new EnvVarEngine(store);

		engine.SetManagedVar("DENO_TLS_CA_STORE", "system", TargetScope.User);
		engine.EnsureTokenInVar("NODE_OPTIONS", "--use-openssl-ca", TargetScope.User);

		var snippetPath = store.GetManagedSnippetPath(TargetScope.User);
		Assert.True(File.Exists(snippetPath));
		Assert.Equal("system", engine.GetEffectiveValue("DENO_TLS_CA_STORE", TargetScope.User));
		Assert.True(EnvVarEngine.ContainsToken(engine.GetEffectiveValue("NODE_OPTIONS", TargetScope.User), "--use-openssl-ca"));

		var bashrcAfter = File.ReadAllText(bashrc, Encoding.UTF8);
		Assert.Contains("export EDITOR=vim", bashrcAfter, StringComparison.Ordinal);
		Assert.Contains(">>> RevokeCNCerts managed env >>>", bashrcAfter, StringComparison.Ordinal);
		Assert.True(File.Exists(Path.Combine(fakeHome, ".config", "fish", "conf.d", "revokecncerts.fish")));
		Assert.Contains(snippetPath, ownership.Paths);
		Assert.Contains(bashrc, ownership.Paths);

		// Removing both managed vars cleans up env.sh, fish conf, and fenced block while preserving user bashrc!
		engine.RemoveManagedVar("DENO_TLS_CA_STORE", TargetScope.User);
		engine.RemoveTokenFromVar("NODE_OPTIONS", "--use-openssl-ca", TargetScope.User);

		Assert.False(File.Exists(snippetPath));
		Assert.False(File.Exists(Path.Combine(fakeHome, ".config", "fish", "conf.d", "revokecncerts.fish")));
		var bashrcRestored = File.ReadAllText(bashrc, Encoding.UTF8);
		Assert.Equal("export EDITOR=vim\n", bashrcRestored);
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed class InMemoryEnvironmentStore : IEnvironmentStore {
		private readonly Dictionary<(TargetScope Scope, string Name), string> _vars = [];

		public string? GetValue(string name, TargetScope scope) =>
			_vars.TryGetValue((scope, name), out var val) ? val : null;

		public void SetValue(string name, string value, TargetScope scope) =>
			_vars[(scope, name)] = value;

		public void RemoveValue(string name, TargetScope scope) =>
			_vars.Remove((scope, name));
	}

	private sealed class RecordingOwnershipRestorer : IFileOwnershipRestorer {
		public List<string> Paths { get; } = [];
		public void RestoreUserOwnershipIfSudo(string path) => Paths.Add(path);
	}
}
