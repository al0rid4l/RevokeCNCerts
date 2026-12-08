using System.Text;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.EnvVars;

namespace RevokeCNCerts.Adapters.Runtimes;

public sealed class DenoAdapter(
	EnvVarEngine envVarEngine,
	OsTrustInheritanceChecker osTrustChecker,
	IRuntimeExecutableLocator executableLocator) : ITargetAdapter {
	public const string AdapterId = "runtime-deno";
	private const string VarDenoCaStore = "DENO_TLS_CA_STORE";
	private const string ExpectedValue = "system";
	private const string ArchiveDenoKey = "env:DENO_TLS_CA_STORE";

	public string Id => AdapterId;
	public TargetCategory Category => TargetCategory.Runtime;
	public string DisplayName => "Deno (DENO_TLS_CA_STORE=system)";
	public IReadOnlyList<string> SupportedPlatforms => ["all"];
	public TargetScope SupportedScope => TargetScope.All;
	public TargetMode Mode => TargetMode.Mutating;
	public TrustStoreModel TrustStoreModel => TrustStoreModel.ExplicitDistrust;

	public IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope) {
		if (executableLocator.FindExecutable("deno") is null) {
			return [];
		}

		var instanceScope = effectiveScope == TargetScope.User ? TargetScope.User : TargetScope.System;
		var instId = instanceScope == TargetScope.User ? "deno-env-user" : "deno-env-system";
		return [new TargetInstance(Id, instId, DisplayName, instanceScope)];
	}

	public TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		var current = envVarEngine.GetScopeValue(VarDenoCaStore, instance.Scope);
		var isSet = string.Equals(current?.Trim(), ExpectedValue, StringComparison.OrdinalIgnoreCase);

		var blocked = isSet
			? new HashSet<string>(tlsDesired.Select(static x => x.Metadata.Sha256), StringComparer.OrdinalIgnoreCase)
			: new HashSet<string>(StringComparer.OrdinalIgnoreCase);

		return TrustStoreFilter.ComputeDelta(
			blocked,
			tlsDesired,
			[],
			owned,
			instance,
			notes: $"Sets {VarDenoCaStore}={ExpectedValue} so Deno delegates TLS trust to the OS trust store.");
	}

	public ApplyResult Apply(
		TargetPlan plan,
		IReadOnlyDictionary<string, LoadedCertEntry> entriesBySha256,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		AdapterLedgerEntry owned) {
		var scope = plan.Instance.Scope;
		var current = envVarEngine.GetScopeValue(VarDenoCaStore, scope);
		if (string.Equals(current?.Trim(), ExpectedValue, StringComparison.OrdinalIgnoreCase)) {
			return new ApplyResult(plan.Instance, true, [], [], []);
		}

		var archived = new List<ArchivedCert>();
		if (!string.IsNullOrWhiteSpace(current)
			&& !owned.ArchivedCerts.Any(static a => string.Equals(a.Alias, ArchiveDenoKey, StringComparison.Ordinal))) {
			archived.Add(new ArchivedCert(ArchiveDenoKey, ArchiveDenoKey, Convert.ToBase64String(Encoding.UTF8.GetBytes(current))));
		}

		envVarEngine.SetManagedVar(VarDenoCaStore, ExpectedValue, scope);
		return new ApplyResult(plan.Instance, true, plan.ToAddSha256, plan.ToRemoveSha256, archived);
	}

	public VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired) {
		var tlsDesired = desired.Where(static e => e.Metadata.Category != CertCategory.CodeSigning).ToList();
		var current = envVarEngine.GetEffectiveValue(VarDenoCaStore, TargetScope.All);

		if (!string.Equals(current?.Trim(), ExpectedValue, StringComparison.OrdinalIgnoreCase)) {
			return new VerifyResult(
				instance,
				VerifyStatus.Drifted,
				[],
				[.. tlsDesired.Select(static x => x.Metadata.Sha256)],
				[],
				Reason: $"{VarDenoCaStore} is '{current ?? "(unset)"}'; expected '{ExpectedValue}' (must not include 'mozilla').");
		}

		var osCov = osTrustChecker.EvaluateTlsCoverage(tlsDesired);
		if (osCov.MissingSha256.Count > 0) {
			return new VerifyResult(
				instance,
				VerifyStatus.Drifted,
				osCov.CoveredSha256,
				osCov.MissingSha256,
				osCov.UnsupportedSha256,
				Reason: $"{VarDenoCaStore}=system is set, but the underlying OS trust store is missing {osCov.MissingSha256.Count} revoked cert(s).");
		}

		if (osCov.UnsupportedSha256.Count > 0) {
			return new VerifyResult(
				instance,
				VerifyStatus.PartiallyProtected,
				osCov.CoveredSha256,
				[],
				osCov.UnsupportedSha256,
				Reason: $"{VarDenoCaStore}=system delegates to a PositiveTrustOnly OS trust store; {osCov.UnsupportedSha256.Count} non-root TLS entries are unsupported.");
		}

		return new VerifyResult(
			instance,
			VerifyStatus.Protected,
			osCov.CoveredSha256,
			[],
			[],
			Reason: $"{VarDenoCaStore}=system delegates to verified OS distrust store.");
	}

	public void Restore(
		TargetInstance instance,
		AdapterLedgerEntry owned,
		BaselineBackupManager baselineBackup,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		var scope = owned.Scope ?? instance.Scope;
		var prior = owned.ArchivedCerts.FirstOrDefault(static a => string.Equals(a.Alias, ArchiveDenoKey, StringComparison.Ordinal));
		if (prior is not null && !string.IsNullOrEmpty(prior.Base64Der)) {
			try {
				envVarEngine.SetManagedVar(VarDenoCaStore, Encoding.UTF8.GetString(Convert.FromBase64String(prior.Base64Der)), scope);
				return;
			}
			catch (FormatException) {
				// Fall through to removal.
			}
		}

		envVarEngine.RemoveManagedVarIfMatching(VarDenoCaStore, ExpectedValue, scope);
	}
}
