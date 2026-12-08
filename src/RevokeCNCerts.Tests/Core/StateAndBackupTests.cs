using System.Text;

using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;

using Xunit;

namespace RevokeCNCerts.Tests.Core;

public sealed class StateAndBackupTests : IDisposable {
	private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "RevokeCNCerts_StorageTests_" + Guid.NewGuid().ToString("N"));

	public StateAndBackupTests() {
		Directory.CreateDirectory(_tempRoot);
	}

	[Fact]
	public void ConfigStoreSavesLoadsAndUnionsAllowlists() {
		var ownership = new RecordingOwnershipRestorer();
		var store = new ConfigStore(ownership);
		var path = Path.Combine(_tempRoot, "user", "config.json");

		var defaultCfg = ConfigStore.LoadOrDefault(path);
		Assert.Equal("balanced", defaultCfg.Policy.Preset);

		var updated = defaultCfg with { Policy = defaultCfg.Policy with { Preset = "strict", IncludeHkMo = true } };
		store.Save(path, updated, isUserScope: true);

		var reloaded = ConfigStore.LoadOrDefault(path);
		Assert.Equal("strict", reloaded.Policy.Preset);
		Assert.True(reloaded.Policy.IncludeHkMo);
		Assert.Contains(path, ownership.RestoredPaths);

		var merged = ConfigStore.MergeAllowlists(
			new AllowlistConfig(["aaa", "bbb"], ["OrgA"]),
			new AllowlistConfig(["BBB", "ccc"], ["orga", "OrgB"]));

		Assert.Equal(3, merged.Sha256.Count);
		Assert.Equal(2, merged.Orgs.Count);
	}

	[Fact]
	public void StateLedgerStorePersistsOwnedEntriesAndArchivedCertsWithoutPolicy() {
		var ownership = new RecordingOwnershipRestorer();
		var store = new StateLedgerStore(ownership);
		var path = Path.Combine(_tempRoot, "state.json");

		var ledger = new OwnedLedger(
			SchemaVersion: 1,
			LastCatalogSerial: 15,
			LastSyncAt: new DateTimeOffset(2026, 12, 8, 8, 0, 0, TimeSpan.Zero),
			Adapters: new Dictionary<string, AdapterLedgerEntry>(StringComparer.Ordinal) {
				[OwnedLedger.MakeKey("os-windows", "LocalMachine")] = new(
					"os-windows",
					"LocalMachine",
					["aaaa", "bbbb"],
					[new ArchivedCert("myroot", "aaaa", "AQID")])
			});

		store.Save(path, ledger, isUserScope: false);
		var json = File.ReadAllText(path, Encoding.UTF8);
		Assert.DoesNotContain("preset", json, StringComparison.OrdinalIgnoreCase);

		var reloaded = StateLedgerStore.LoadOrEmpty(path);
		Assert.Equal(15, reloaded.LastCatalogSerial);
		var entry = reloaded.Adapters[OwnedLedger.MakeKey("os-windows", "LocalMachine")];
		Assert.Equal(2, entry.OwnedSha256.Count);
		Assert.Single(entry.ArchivedCerts);
		Assert.Equal("AQID", entry.ArchivedCerts[0].Base64Der);
	}

	[Fact]
	public void BaselineBackupManagerPreservesFirstTouchOriginalAndDetectsConflict() {
		var ownership = new RecordingOwnershipRestorer();
		var manager = new BaselineBackupManager(ownership);
		var baselineDir = Path.Combine(_tempRoot, "baseline");
		var targetFile = Path.Combine(_tempRoot, "ca-certificates.conf");

		File.WriteAllText(targetFile, "original-content\n", Encoding.UTF8);
		var first = manager.CaptureFirstTouchIfAbsent(baselineDir, "os-linux", targetFile);

		// Simulate apply modifying targetFile and recording post-apply hash.
		File.WriteAllText(targetFile, "applied-by-tool\n", Encoding.UTF8);
		manager.RecordPostApplyFileHash(baselineDir, targetFile);

		// A second CaptureFirstTouchIfAbsent must NOT overwrite the baseline original!
		var second = manager.CaptureFirstTouchIfAbsent(baselineDir, "os-linux", targetFile);
		Assert.Equal(first.OriginalSha256, second.OriginalSha256);

		// External user/OS edit after apply triggers RestoreConflictException when force=false.
		File.WriteAllText(targetFile, "modified-by-user-later\n", Encoding.UTF8);
		var manifest = BaselineBackupManager.LoadManifest(baselineDir);
		var record = manifest.Files[Path.GetFullPath(targetFile)];

		Assert.Throws<RestoreConflictException>(() => manager.RestoreRawBaselineFile(record, baselineDir, force: false));
		Assert.Equal("modified-by-user-later\n", File.ReadAllText(targetFile, Encoding.UTF8));

		// With force=true, original baseline is restored.
		manager.RestoreRawBaselineFile(record, baselineDir, force: true);
		Assert.Equal("original-content\n", File.ReadAllText(targetFile, Encoding.UTF8));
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