using System.ComponentModel;
using System.Security.Cryptography;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Storage;

namespace RevokeCNCerts.Core.Orchestration;

public sealed record PlanSummary(
	int CatalogSerial,
	string Platform,
	TargetScope EffectiveScope,
	int SelectedEntryCount,
	IReadOnlyList<TargetPlan> Plans);

public sealed record ApplySummary(
	int CatalogSerial,
	string Platform,
	TargetScope EffectiveScope,
	bool HasFailures,
	IReadOnlyList<ApplyResult> Results,
	OwnedLedger UpdatedLedger);

public sealed record ScopedApplySummary(
	ApplySummary Summary,
	OwnedLedger UpdatedSystemLedger,
	OwnedLedger UpdatedUserLedger,
	bool SystemLedgerTouched,
	bool UserLedgerTouched);

public sealed record VerifySummary(
	int CatalogSerial,
	string Platform,
	bool HasEverApplied,
	int ExitCode,
	IReadOnlyList<VerifyResult> Results);

public sealed record RestoreSummary(
	TargetScope Scope,
	bool RawBaseline,
	bool HasFailures,
	IReadOnlyList<string> RestoredAdapterKeys,
	IReadOnlyList<string> Errors,
	OwnedLedger UpdatedLedger);

public sealed record EnvironmentSnapshot(
	IReadOnlyList<TargetInstance> DetectedTargets,
	IReadOnlyList<string> Warnings);

public sealed class RevocationOrchestrator(
	IReadOnlyList<ITargetAdapter> adapters,
	IPrivilegeChecker privilegeChecker,
	BaselineBackupManager baselineBackup,
	string? platformKeyOverride = null,
	Func<DateTimeOffset>? clock = null) {
	private readonly string _platformKey = platformKeyOverride ?? PathLayout.GetCurrentPlatformKey();
	private readonly Func<DateTimeOffset> _clock = clock ?? (static () => DateTimeOffset.UtcNow);

	public EnvironmentSnapshot InspectEnvironment(TargetScope requestedScope, IReadOnlySet<string>? disabledAdapters = null) {
		var detected = new List<TargetInstance>();
		var warnings = new List<string>();

		foreach (var adapter in FilterAdapters(targetFilter: null, disabledAdapters)) {
			foreach (var instance in adapter.Detect(requestedScope)) {
				detected.Add(instance);
				if (adapter.Category is TargetCategory.Browser or TargetCategory.App
					&& adapter.Mode == TargetMode.Mutating) {
					var probe = adapter.Verify(instance, []);
					if (probe.Status == VerifyStatus.Unsupported && !string.IsNullOrWhiteSpace(probe.Reason)) {
						warnings.Add($"{instance.DisplayName}: {probe.Reason}");
					}
				}
			}
		}

		return new EnvironmentSnapshot(detected, warnings);
	}

	public PlanSummary Plan(
		LoadedCatalog catalog,
		DesiredPolicy policy,
		AllowlistConfig allowlist,
		TargetScope requestedScope,
		OwnedLedger currentLedger,
		IReadOnlySet<string>? targetFilter = null,
		IReadOnlySet<string>? disabledAdapters = null) =>
		PlanScoped(catalog, policy, allowlist, requestedScope, currentLedger, currentLedger, targetFilter, disabledAdapters);

	public PlanSummary PlanScoped(
		LoadedCatalog catalog,
		DesiredPolicy policy,
		AllowlistConfig allowlist,
		TargetScope requestedScope,
		OwnedLedger systemLedger,
		OwnedLedger userLedger,
		IReadOnlySet<string>? targetFilter = null,
		IReadOnlySet<string>? disabledAdapters = null) {
		var desired = RevocationSelector.Select(catalog, policy, allowlist, _platformKey, _clock());
		var plans = new List<TargetPlan>();

		foreach (var adapter in FilterAdapters(targetFilter, disabledAdapters)) {
			foreach (var instance in adapter.Detect(requestedScope)) {
				var key = OwnedLedger.MakeKey(instance.AdapterId, instance.InstanceId);
				var owned = ResolveOwnedEntry(instance, key, systemLedger.Adapters, userLedger.Adapters);
				plans.Add(adapter.Plan(instance, desired, owned) with { CatalogSerial = catalog.Index.Serial });
			}
		}

		return new PlanSummary(catalog.Index.Serial, _platformKey, requestedScope, desired.Count, plans);
	}

	public ApplySummary Apply(
		LoadedCatalog catalog,
		DesiredPolicy policy,
		AllowlistConfig allowlist,
		TargetScope requestedScope,
		OwnedLedger currentLedger,
		string baselineDir,
		IReadOnlySet<string>? targetFilter = null,
		IReadOnlySet<string>? disabledAdapters = null) =>
		ApplyScoped(
			catalog,
			policy,
			allowlist,
			requestedScope,
			currentLedger,
			currentLedger,
			baselineDir,
			baselineDir,
			targetFilter,
			disabledAdapters).Summary;

	public ScopedApplySummary ApplyScoped(
		LoadedCatalog catalog,
		DesiredPolicy policy,
		AllowlistConfig allowlist,
		TargetScope requestedScope,
		OwnedLedger systemLedger,
		OwnedLedger userLedger,
		string systemBaselineDir,
		string userBaselineDir,
		IReadOnlySet<string>? targetFilter = null,
		IReadOnlySet<string>? disabledAdapters = null) {
		var isElevated = privilegeChecker.IsElevated();
		if (RequiresElevation(requestedScope) && !isElevated) {
			throw new ElevationRequiredException($"Administrator / root privileges are required for --scope {requestedScope.ToString().ToLowerInvariant()}.");
		}

		var desired = RevocationSelector.Select(catalog, policy, allowlist, _platformKey, _clock());
		var entriesBySha = new Dictionary<string, LoadedCertEntry>(desired.Count, StringComparer.OrdinalIgnoreCase);
		foreach (var item in desired) {
			entriesBySha[item.Metadata.Sha256] = item;
		}

		var workItems = new List<(ITargetAdapter Adapter, TargetInstance Instance)>();
		foreach (var adapter in FilterAdapters(targetFilter, disabledAdapters)) {
			foreach (var instance in adapter.Detect(requestedScope)) {
				if (adapter.Mode is TargetMode.Mutating or TargetMode.DeclarativeExport
					&& instance.Scope == TargetScope.System
					&& !isElevated) {
					throw new ElevationRequiredException(
						$"Target '{instance.DisplayName}' requires elevated privileges. Re-run as Administrator/sudo or pass --scope user.");
				}

				workItems.Add((adapter, instance));
			}
		}

		var sameLedgerStore = ReferenceEquals(systemLedger, userLedger)
			&& string.Equals(Path.GetFullPath(systemBaselineDir), Path.GetFullPath(userBaselineDir), StringComparison.OrdinalIgnoreCase);
		var updatedSystemAdapters = new Dictionary<string, AdapterLedgerEntry>(systemLedger.Adapters, StringComparer.Ordinal);
		var updatedUserAdapters = sameLedgerStore
			? updatedSystemAdapters
			: new Dictionary<string, AdapterLedgerEntry>(userLedger.Adapters, StringComparer.Ordinal);
		var systemTouched = false;
		var userTouched = false;
		var results = new List<ApplyResult>(workItems.Count);
		var hasFailures = false;

		foreach (var (adapter, instance) in workItems) {
			if (adapter.Mode == TargetMode.VerifyOnly) {
				results.Add(new ApplyResult(instance, true, [], [], [], Notes: "Verify-only target; no mutation required."));
				continue;
			}

			var isUserInstance = instance.Scope == TargetScope.User;
			var key = OwnedLedger.MakeKey(instance.AdapterId, instance.InstanceId);
			var hasLegacySystemUserEntry = !sameLedgerStore && isUserInstance && updatedSystemAdapters.ContainsKey(key);
			var owned = ResolveOwnedEntry(instance, key, updatedSystemAdapters, updatedUserAdapters);
			var targetBaselineDir = isUserInstance ? userBaselineDir : systemBaselineDir;

			try {
				if (hasLegacySystemUserEntry) {
					baselineBackup.MigrateLegacyRecordsIfAbsent(
						systemBaselineDir,
						userBaselineDir,
						instance.AdapterId,
						instance.Location,
						destinationIsUserScope: true);
				}

				var plan = adapter.Plan(instance, desired, owned) with { CatalogSerial = catalog.Index.Serial };
				var applyResult = adapter.Apply(plan, entriesBySha, baselineBackup, targetBaselineDir, owned);
				results.Add(applyResult);

				if (applyResult.Succeeded) {
					var merged = MergeLedgerEntry(owned, applyResult, instance.Scope);
					if (isUserInstance) {
						updatedUserAdapters[key] = merged;
						userTouched = true;
						if (hasLegacySystemUserEntry && updatedSystemAdapters.Remove(key)) {
							systemTouched = true;
						}
					}
					else {
						updatedSystemAdapters[key] = merged;
						systemTouched = true;
					}
				}
				else {
					hasFailures = true;
				}
			}
			catch (AdapterOperationException ex) {
				hasFailures = true;
				results.Add(new ApplyResult(instance, false, [], [], [], ErrorMessage: ex.Message));
			}
			catch (IOException ex) {
				hasFailures = true;
				results.Add(new ApplyResult(instance, false, [], [], [], ErrorMessage: ex.Message));
			}
			catch (UnauthorizedAccessException ex) {
				hasFailures = true;
				results.Add(new ApplyResult(instance, false, [], [], [], ErrorMessage: ex.Message));
			}
			catch (CryptographicException ex) {
				hasFailures = true;
				results.Add(new ApplyResult(instance, false, [], [], [], ErrorMessage: ex.Message));
			}
			catch (Win32Exception ex) {
				hasFailures = true;
				results.Add(new ApplyResult(instance, false, [], [], [], ErrorMessage: ex.Message));
			}
			catch (FormatException ex) {
				hasFailures = true;
				results.Add(new ApplyResult(instance, false, [], [], [], ErrorMessage: ex.Message));
			}
		}

		var now = _clock();
		var updatedSystemLedger = systemTouched
			? new OwnedLedger(systemLedger.SchemaVersion, catalog.Index.Serial, now, updatedSystemAdapters)
			: systemLedger;
		var updatedUserLedger = sameLedgerStore
			? updatedSystemLedger
			: (userTouched
				? new OwnedLedger(userLedger.SchemaVersion, catalog.Index.Serial, now, updatedUserAdapters)
				: userLedger);

		var combinedAdapters = new Dictionary<string, AdapterLedgerEntry>(updatedSystemAdapters, StringComparer.Ordinal);
		if (!sameLedgerStore) {
			foreach (var (k, v) in updatedUserAdapters) {
				combinedAdapters[k] = v;
			}
		}

		var combinedLedger = new OwnedLedger(
			SchemaVersion: systemLedger.SchemaVersion,
			LastCatalogSerial: catalog.Index.Serial,
			LastSyncAt: now,
			Adapters: combinedAdapters);

		var summary = new ApplySummary(catalog.Index.Serial, _platformKey, requestedScope, hasFailures, results, combinedLedger);
		return new ScopedApplySummary(summary, updatedSystemLedger, updatedUserLedger, systemTouched, userTouched);
	}

	public VerifySummary Verify(
		LoadedCatalog catalog,
		DesiredPolicy policy,
		AllowlistConfig allowlist,
		bool hasEverApplied,
		IReadOnlySet<string>? targetFilter = null,
		IReadOnlySet<string>? disabledAdapters = null) {
		var desired = RevocationSelector.Select(catalog, policy, allowlist, _platformKey, _clock());
		var results = new List<VerifyResult>();

		foreach (var adapter in FilterAdapters(targetFilter, disabledAdapters)) {
			var instances = adapter.Detect(TargetScope.All);
			if (instances.Count == 0) {
				results.Add(new VerifyResult(
					new TargetInstance(adapter.Id, "none", adapter.DisplayName, adapter.SupportedScope),
					VerifyStatus.NotInstalled,
					[],
					[],
					[]));
				continue;
			}

			foreach (var instance in instances) {
				try {
					results.Add(adapter.Verify(instance, desired));
				}
				catch (AdapterOperationException ex) {
					results.Add(new VerifyResult(instance, VerifyStatus.Unsupported, [], [], [], Reason: ex.Message));
				}
				catch (IOException ex) {
					results.Add(new VerifyResult(instance, VerifyStatus.Unsupported, [], [], [], Reason: ex.Message));
				}
				catch (UnauthorizedAccessException ex) {
					results.Add(new VerifyResult(instance, VerifyStatus.Unsupported, [], [], [], Reason: ex.Message));
				}
				catch (CryptographicException ex) {
					results.Add(new VerifyResult(instance, VerifyStatus.Unsupported, [], [], [], Reason: ex.Message));
				}
			}
		}

		var exitCode = results.Any(static r => r.Status == VerifyStatus.Drifted)
			? ExitCodes.Drifted
			: ExitCodes.Ok;

		return new VerifySummary(catalog.Index.Serial, _platformKey, hasEverApplied, exitCode, results);
	}

	public RestoreSummary Restore(
		TargetScope scope,
		OwnedLedger currentLedger,
		string baselineDir,
		bool rawBaseline,
		bool force) {
		var isElevated = privilegeChecker.IsElevated();
		if (RequiresElevation(scope) && !isElevated) {
			throw new ElevationRequiredException($"Administrator / root privileges are required to restore --scope {scope.ToString().ToLowerInvariant()}.");
		}

		var adapterMap = new Dictionary<string, ITargetAdapter>(StringComparer.Ordinal);
		foreach (var adapter in adapters) {
			adapterMap[adapter.Id] = adapter;
		}

		var remaining = new Dictionary<string, AdapterLedgerEntry>(currentLedger.Adapters, StringComparer.Ordinal);
		var restoredKeys = new List<string>();
		var errors = new List<string>();

		foreach (var (key, entry) in currentLedger.Adapters) {
			if (!adapterMap.TryGetValue(entry.AdapterId, out var adapter)) {
				errors.Add($"No registered adapter found for ledger entry '{key}'.");
				continue;
			}

			var detected = new List<TargetInstance>();
			detected.AddRange(adapter.Detect(TargetScope.System));
			detected.AddRange(adapter.Detect(TargetScope.User));
			var instance = detected.FirstOrDefault(i =>
					string.Equals(i.InstanceId, entry.InstanceId, StringComparison.Ordinal)
					&& (entry.Scope is null || i.Scope == entry.Scope))
				?? new TargetInstance(entry.AdapterId, entry.InstanceId, adapter.DisplayName, entry.Scope ?? scope);

			if (scope != TargetScope.All && instance.Scope != scope) {
				continue;
			}

			if (adapter.Mode is TargetMode.Mutating or TargetMode.DeclarativeExport
				&& instance.Scope == TargetScope.System
				&& !isElevated) {
				throw new ElevationRequiredException(
					$"Restoring '{instance.DisplayName}' requires elevated privileges.");
			}

			try {
				adapter.Restore(instance, entry, baselineBackup, baselineDir, rawBaseline, force);
				remaining.Remove(key);
				restoredKeys.Add(key);
			}
			catch (RestoreConflictException ex) {
				errors.Add(ex.Message);
			}
			catch (AdapterOperationException ex) {
				errors.Add(ex.Message);
			}
			catch (IOException ex) {
				errors.Add(ex.Message);
			}
			catch (UnauthorizedAccessException ex) {
				errors.Add(ex.Message);
			}
			catch (CryptographicException ex) {
				errors.Add(ex.Message);
			}
			catch (Win32Exception ex) {
				errors.Add(ex.Message);
			}
			catch (FormatException ex) {
				errors.Add(ex.Message);
			}
		}

		var updatedLedger = currentLedger with { Adapters = remaining };
		return new RestoreSummary(scope, rawBaseline, errors.Count > 0, restoredKeys, errors, updatedLedger);
	}

	private IEnumerable<ITargetAdapter> FilterAdapters(
		IReadOnlySet<string>? targetFilter,
		IReadOnlySet<string>? disabledAdapters) {
		foreach (var adapter in adapters) {
			if (!SupportsPlatform(adapter, _platformKey)) {
				continue;
			}

			if (disabledAdapters is not null && disabledAdapters.Contains(adapter.Id)) {
				continue;
			}

			if (targetFilter is { Count: > 0 } && !targetFilter.Contains(adapter.Id)) {
				continue;
			}

			yield return adapter;
		}
	}

	private static bool SupportsPlatform(ITargetAdapter adapter, string platformKey) {
		foreach (var p in adapter.SupportedPlatforms) {
			if (string.Equals(p, "all", StringComparison.OrdinalIgnoreCase)
				|| string.Equals(p, platformKey, StringComparison.OrdinalIgnoreCase)) {
				return true;
			}
		}

		return false;
	}

	private static bool RequiresElevation(TargetScope scope) =>
		scope is TargetScope.System or TargetScope.All;

	private static AdapterLedgerEntry ResolveOwnedEntry(
		TargetInstance instance,
		string key,
		IReadOnlyDictionary<string, AdapterLedgerEntry> systemAdapters,
		IReadOnlyDictionary<string, AdapterLedgerEntry> userAdapters) {
		if (instance.Scope == TargetScope.User) {
			if (userAdapters.TryGetValue(key, out var userEntry)) {
				return userEntry;
			}

			if (systemAdapters.TryGetValue(key, out var legacySystemEntry)) {
				return legacySystemEntry;
			}

			return AdapterLedgerEntry.Empty(instance.AdapterId, instance.InstanceId, TargetScope.User);
		}

		return systemAdapters.TryGetValue(key, out var systemEntry)
			? systemEntry
			: AdapterLedgerEntry.Empty(instance.AdapterId, instance.InstanceId, instance.Scope);
	}

	private static AdapterLedgerEntry MergeLedgerEntry(AdapterLedgerEntry previous, ApplyResult result, TargetScope instanceScope) {
		var ownedSet = new HashSet<string>(previous.OwnedSha256, StringComparer.OrdinalIgnoreCase);
		foreach (var added in result.AddedSha256) {
			ownedSet.Add(added);
		}

		foreach (var removed in result.RemovedSha256) {
			ownedSet.Remove(removed);
		}

		var archivedBySha = new Dictionary<string, ArchivedCert>(StringComparer.OrdinalIgnoreCase);
		foreach (var arch in previous.ArchivedCerts) {
			archivedBySha[arch.Sha256] = arch;
		}

		foreach (var arch in result.ArchivedCerts) {
			archivedBySha[arch.Sha256] = arch;
		}

		foreach (var removed in result.RemovedSha256) {
			archivedBySha.Remove(removed);
		}

		var sortedOwned = ownedSet.OrderBy(static s => s, StringComparer.Ordinal).ToList();
		var archivedList = archivedBySha.Values.ToList();
		return new AdapterLedgerEntry(previous.AdapterId, previous.InstanceId, sortedOwned, archivedList, instanceScope);
	}
}