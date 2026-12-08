using System.Text;

using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Tests.TestHelpers;

using Xunit;

namespace RevokeCNCerts.Tests.Engines;

public sealed class CaBundleEngineTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_BundleTests_" + Guid.NewGuid().ToString("N"));

	public CaBundleEngineTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void BuildFilteredBundleSubtractsRevokedRootsFromBaseRootsOffline() {
		var trusted1 = EphemeralCertFactory.CreateRootCa("CN=Trusted Root 1, C=US");
		var trusted2 = EphemeralCertFactory.CreateRootCa("CN=Trusted Root 2, C=DE");
		var revoked = EphemeralCertFactory.CreateRootCa("CN=Revoked CN Root, C=CN");

		var baseRootsPath = Path.Combine(_tempRoot, "base-roots.pem");
		File.WriteAllText(baseRootsPath, trusted1.Pem + trusted2.Pem + revoked.Pem, new UTF8Encoding(false));

		var outputPath = Path.Combine(_tempRoot, "out", "ca-bundle.pem");
		var ownership = new RecordingOwnershipRestorer();
		var engine = new CaBundleEngine(ownership);

		var revokedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { revoked.Sha256 };
		var result = engine.BuildFilteredBundle(baseRootsPath, revokedSet, outputPath, isUserScope: true);

		Assert.Equal(3, result.BaseCount);
		Assert.Equal(1, result.RemovedCount);
		Assert.Equal(2, result.OutputCount);
		Assert.True(File.Exists(outputPath));
		Assert.Contains(outputPath, ownership.Paths);

		var remainingRevoked = CaBundleEngine.FindPresentRevokedRoots(outputPath, revokedSet);
		Assert.Empty(remainingRevoked);

		var trustedPresent = CaBundleEngine.FindPresentRevokedRoots(
			outputPath,
			new HashSet<string>(StringComparer.OrdinalIgnoreCase) { trusted1.Sha256, trusted2.Sha256 });
		Assert.Equal(2, trustedPresent.Count);
	}

	public void Dispose() {
		if (Directory.Exists(_tempRoot)) {
			Directory.Delete(_tempRoot, recursive: true);
		}
	}

	private sealed class RecordingOwnershipRestorer : IFileOwnershipRestorer {
		public List<string> Paths { get; } = [];
		public void RestoreUserOwnershipIfSudo(string path) => Paths.Add(path);
	}
}