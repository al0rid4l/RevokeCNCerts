using System.Text;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Bundle;
using RevokeCNCerts.Engines.Declarative;

namespace RevokeCNCerts.Adapters.Os;

public sealed class NixOsAdapter(
	IFileOwnershipRestorer ownershipRestorer,
	string rootPrefix = "/",
	string? userHomeOverride = null) : ITargetAdapter {
	public const string AdapterId = "os-nixos";
	private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.Os;
	public string DisplayName => "NixOS Declarative Trust Module";
	public IReadOnlyList<string> SupportedPlatforms => ["linux"];
	public TargetScope SupportedScope => TargetScope.All;
	public TargetMode Mode => TargetMode.DeclarativeExport;
	public TrustStoreModel TrustStoreModel => TrustStoreModel.PositiveTrustOnly;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) {
		if (!File.Exists(CombineRoot("etc", "NIXOS"))) {
			return [];
		}

		if (effectiveScope == TargetScope.User) {
			var modulePath = ResolveModulePath(TargetScope.User);
			return [new TargetInstance(Id, "user-module", "NixOS Declarative Module (User)", TargetScope.User, modulePath)];
		}

		var systemModulePath = ResolveModulePath(TargetScope.System);
		return [new TargetInstance(Id, "system-module", "NixOS Declarative Module (System)", TargetScope.System, systemModulePath)];
	}

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, desired);
		var bundlePath = CombineRoot("etc", "ssl", "certs", "ca-bundle.crt");
		var applicableShas = new HashSet<string>(applicable.Select(static x => x.Metadata.Sha256), StringComparer.OrdinalIgnoreCase);
		var stillPresent = new HashSet<string>(
			CaBundleEngine.FindPresentRevokedRoots(bundlePath, applicableShas),
			StringComparer.OrdinalIgnoreCase);

		var blocked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		foreach (var sha in applicableShas) {
			if (!stillPresent.Contains(sha)) {
				blocked.Add(sha);
			}
		}

		return TrustStoreFilter.ComputeDelta(
			blocked,
			applicable,
			unsupported,
			owned,
			instance,
			notes: $"Writes NixOS module to {instance.Location}; requires 'nixos-rebuild switch' to activate.");
	}

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) {
		var modulePath = plan.Instance.Location ?? ResolveModulePath(plan.Instance.Scope);
		var isUserScope = plan.Instance.Scope == TargetScope.User;
		var allEntries = entriesBySha256.Values.ToList();
		var nixContent = DeclarativeGeneratorEngine.GenerateNixOsModule(allEntries, catalogSerial: 0);

		var dir = Path.GetDirectoryName(modulePath);
		if (!string.IsNullOrEmpty(dir)) {
			Directory.CreateDirectory(dir);
			if (isUserScope) {
				ownershipRestorer.RestoreUserOwnershipIfSudo(dir);
			}
		}

		var tmpPath = modulePath + ".tmp." + Guid.NewGuid().ToString("N");
		File.WriteAllText(tmpPath, nixContent, Utf8NoBom);
		File.Move(tmpPath, modulePath, overwrite: true);
		if (isUserScope) {
			ownershipRestorer.RestoreUserOwnershipIfSudo(modulePath);
		}

		var notes = $"Wrote NixOS module to {modulePath}. Add it to imports = [ {modulePath} ]; in /etc/nixos/configuration.nix and run `sudo nixos-rebuild switch`.";
		var added = plan.ToAddSha256.Count > 0 ? plan.ToAddSha256 : plan.AlreadySatisfiedSha256;
		return new ApplyResult(plan.Instance, true, added, plan.ToRemoveSha256, [], Notes: notes);
	}

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var (applicable, unsupported) = TrustStoreFilter.Filter(TrustStoreModel, desired);
		var bundlePath = CombineRoot("etc", "ssl", "certs", "ca-bundle.crt");
		var applicableShas = new HashSet<string>(applicable.Select(static x => x.Metadata.Sha256), StringComparer.OrdinalIgnoreCase);
		var stillPresent = new HashSet<string>(
			CaBundleEngine.FindPresentRevokedRoots(bundlePath, applicableShas),
			StringComparer.OrdinalIgnoreCase);

		var covered = new List<string>();
		var missing = new List<string>();
		foreach (var item in applicable) {
			var sha = item.Metadata.Sha256;
			if (stillPresent.Contains(sha)) {
				missing.Add(sha);
			}
			else {
				covered.Add(sha);
			}
		}

		var unsupportedShas = unsupported.Select(static x => x.Metadata.Sha256).ToList();
		var status = missing.Count > 0
			? VerifyStatus.Drifted
			: (unsupportedShas.Count > 0 ? VerifyStatus.PartiallyProtected : VerifyStatus.Protected);
		var reason = status switch {
			VerifyStatus.Drifted => "Revoked roots are still present in /etc/ssl/certs/ca-bundle.crt; import the generated module and run `sudo nixos-rebuild switch`.",
			VerifyStatus.PartiallyProtected => "Active /etc/ssl/certs/ca-bundle.crt excludes all target roots; intermediate/cross-signed entries are enforced via Chromium/Firefox policies.",
			_ => null
		};

		return new VerifyResult(instance, status, covered, missing, unsupportedShas, reason);
	}

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		var modulePath = instance.Location ?? ResolveModulePath(instance.Scope);
		if (File.Exists(modulePath)) {
			File.Delete(modulePath);
		}
	}

	private string ResolveModulePath(TargetScope scope) {
		if (scope == TargetScope.User) {
			var home = userHomeOverride ?? PathLayout.ResolveUserHome(HostPlatformKind.Linux);
			return Path.Combine(home, ".config", "revokecncerts", "revokecncerts.nix");
		}

		return CombineRoot("etc", "revokecncerts", "revokecncerts.nix");
	}

	private string CombineRoot(params string[] parts) {
		var current = rootPrefix;
		foreach (var part in parts) {
			current = Path.Combine(current, part);
		}

		return current;
	}
}