using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Nss;

namespace RevokeCNCerts.Adapters.Browsers;

public sealed class LinuxUserNssAdapter(
	NssEngine nssEngine,
	string? userHomeOverride = null) : ITargetAdapter {
	public const string AdapterId = "browser-linux-nss";

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.Browser;
	public string DisplayName => "Linux Shared User NSS (~/.pki/nssdb)";
	public IReadOnlyList<string> SupportedPlatforms => ["linux"];
	public TargetScope SupportedScope => TargetScope.User;
	public TargetMode Mode => TargetMode.Mutating;
	public TrustStoreModel TrustStoreModel => TrustStoreModel.ExplicitDistrust;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) {
		if (effectiveScope == TargetScope.System) {
			return [];
		}

		var home = userHomeOverride ?? PathLayout.ResolveUserHome(HostPlatformKind.Linux);
		var nssdbDir = Path.GetFullPath(Path.Combine(home, ".pki", "nssdb"));
		if (!File.Exists(Path.Combine(nssdbDir, "cert9.db")) || !File.Exists(Path.Combine(nssdbDir, "key4.db"))) {
			return [];
		}

		return [new TargetInstance(Id, nssdbDir, DisplayName, TargetScope.User, nssdbDir)];
	}

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		var dir = instance.Location ?? instance.InstanceId;
		var state = NssEngine.ReadDistrustedCerts(dir);
		if (state.KeyStatus != NssKeyStatus.Unlocked) {
			return new TargetPlan(instance, [], [], [], [.. tlsDesired.Select(static x => x.Metadata.Sha256)], state.Reason);
		}

		return TrustStoreFilter.ComputeDelta(state.DistrustedSha256, tlsDesired, [], owned, instance);
	}

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) {
		var dir = plan.Instance.Location ?? plan.Instance.InstanceId;
		var state = NssEngine.ReadDistrustedCerts(dir);
		if (state.KeyStatus == NssKeyStatus.PrimaryPasswordLocked) {
			return new ApplyResult(plan.Instance, true, [], [], [], Notes: "Skipped: PrimaryPasswordLocked");
		}

		if (state.KeyStatus != NssKeyStatus.Unlocked) {
			return new ApplyResult(plan.Instance, false, [], [], [], ErrorMessage: state.Reason ?? "NSS database is missing or corrupt.");
		}

		var toAdd = new List<LoadedCertEntry>(plan.ToAddSha256.Count);
		foreach (var sha in plan.ToAddSha256) {
			if (entriesBySha256.TryGetValue(sha, out var entry) && entry.Metadata.Category != CertCategory.CodeSigning) {
				toAdd.Add(entry);
			}
		}

		var outcome = nssEngine.ApplyDistrust(dir, toAdd, plan.ToRemoveSha256, baselineBackup, baselineDir, Id, isUserScope: true, owned.ArchivedCerts);
		return new ApplyResult(plan.Instance, true, outcome.AddedSha256, plan.ToRemoveSha256, outcome.ArchivedCerts);
	}

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		var dir = instance.Location ?? instance.InstanceId;
		var state = NssEngine.ReadDistrustedCerts(dir);

		if (state.KeyStatus != NssKeyStatus.Unlocked) {
			var reason = state.KeyStatus == NssKeyStatus.PrimaryPasswordLocked
				? "PrimaryPasswordLocked"
				: state.Reason;
			return new VerifyResult(instance, VerifyStatus.Unsupported, [], [], [.. tlsDesired.Select(static x => x.Metadata.Sha256)], reason);
		}

		var covered = new List<string>();
		var missing = new List<string>();
		foreach (var item in tlsDesired) {
			if (state.DistrustedSha256.Contains(item.Metadata.Sha256)) {
				covered.Add(item.Metadata.Sha256);
			}
			else {
				missing.Add(item.Metadata.Sha256);
			}
		}

		var status = missing.Count > 0 ? VerifyStatus.Drifted : VerifyStatus.Protected;
		return new VerifyResult(instance, status, covered, missing, []);
	}

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		var dir = instance.Location ?? instance.InstanceId;
		nssEngine.Restore(dir, owned, baselineBackup, baselineDir, rawBaseline, force, isUserScope: true);
	}
}