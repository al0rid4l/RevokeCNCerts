using System.Globalization;
using System.Text;
using System.Text.Json;

using RevokeCNCerts.Cli.Composition;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Serialization;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Declarative;

namespace RevokeCNCerts.Cli.Commands;

internal sealed class CommandRunner(AppServices services, TextWriter stdOut, TextWriter stdErr) {
	private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

	public AppServices Services => services;

	public int RunPlan(PolicyCommandOptions options) {
		try {
			var scope = ResolveEffectiveScope(options.Scope);
			var (config, paths, allowlist) = LoadPolicyContext(scope);
			var policy = MergePolicy(config.Policy, options);
			var catalog = ResolveCatalog(options.CatalogPath, config.CatalogPath);
			var ledger = StateLedgerStore.LoadOrEmpty(paths.StateFile);
			var targetFilter = ToSet(options.Targets);
			var disabled = ToSet(config.DisabledAdapters);

			var summary = services.Orchestrator.Plan(catalog, policy, allowlist, scope, ledger, targetFilter, disabled);
			if (IsJson(options.Format)) {
				stdOut.WriteLine(JsonSerializer.Serialize(summary, CoreJsonContext.Default.PlanSummary));
			}
			else {
				stdOut.WriteLine($"Plan (catalog serial {summary.CatalogSerial}, platform {summary.Platform}, scope {summary.EffectiveScope}, selected {summary.SelectedEntryCount} certs)");
				stdOut.WriteLine($"Active config: {paths.ConfigFile}");
				foreach (var plan in summary.Plans) {
					stdOut.WriteLine($"  - {plan.Instance.DisplayName} [{plan.Instance.AdapterId}]: +{plan.ToAddSha256.Count} add, -{plan.ToRemoveSha256.Count} remove, ={plan.AlreadySatisfiedSha256.Count} satisfied, !{plan.UnsupportedSha256.Count} unsupported");
					if (!string.IsNullOrEmpty(plan.Notes)) {
						stdOut.WriteLine($"    Note: {plan.Notes}");
					}
				}
			}

			return ExitCodes.Ok;
		}
		catch (CatalogIntegrityException ex) {
			stdErr.WriteLine($"Catalog error: {ex.Message}");
			return ExitCodes.Error;
		}
		catch (ArgumentException ex) {
			stdErr.WriteLine($"Invalid policy option: {ex.Message}");
			return ExitCodes.Error;
		}
	}

	public int RunApply(ApplyCommandOptions options) {
		try {
			var scope = ResolveEffectiveScope(options.Scope);
			var isUserScope = scope == TargetScope.User;
			var (config, paths, allowlist) = LoadPolicyContext(scope);
			var policy = MergePolicy(config.Policy, options);
			var catalog = ResolveCatalog(options.CatalogPath, config.CatalogPath);
			var ledger = StateLedgerStore.LoadOrEmpty(paths.StateFile);
			var targetFilter = ToSet(options.Targets);
			var disabled = ToSet(config.DisabledAdapters);

			var summary = services.Orchestrator.Apply(
				catalog,
				policy,
				allowlist,
				scope,
				ledger,
				paths.BaselineDir,
				targetFilter,
				disabled);

			services.StateLedgerStore.Save(paths.StateFile, summary.UpdatedLedger, isUserScope);

			if (!summary.HasFailures && !options.NoSave) {
				var updatedConfig = config with { Policy = policy };
				services.ConfigStore.Save(paths.ConfigFile, updatedConfig, isUserScope);
			}

			if (IsJson(options.Format)) {
				stdOut.WriteLine(JsonSerializer.Serialize(summary, CoreJsonContext.Default.ApplySummary));
			}
			else {
				stdOut.WriteLine($"Apply completed (catalog serial {summary.CatalogSerial}, scope {summary.EffectiveScope}):");
				foreach (var res in summary.Results) {
					var statusText = res.Succeeded ? "OK" : "FAILED";
					stdOut.WriteLine($"  - {res.Instance.DisplayName}: {statusText} (+{res.AddedSha256.Count}, -{res.RemovedSha256.Count})");
					if (!string.IsNullOrEmpty(res.ErrorMessage)) {
						stdErr.WriteLine($"    Error: {res.ErrorMessage}");
					}

					if (!string.IsNullOrEmpty(res.Notes)) {
						stdOut.WriteLine($"    Note: {res.Notes}");
					}
				}
			}

			return summary.HasFailures ? ExitCodes.Error : ExitCodes.Ok;
		}
		catch (ElevationRequiredException ex) {
			stdErr.WriteLine($"Elevation required: {ex.Message}");
			return ExitCodes.ElevationRequired;
		}
		catch (CatalogIntegrityException ex) {
			stdErr.WriteLine($"Catalog error: {ex.Message}");
			return ExitCodes.Error;
		}
		catch (ArgumentException ex) {
			stdErr.WriteLine($"Invalid policy option: {ex.Message}");
			return ExitCodes.Error;
		}
	}

	public async Task<int> RunSyncAsync(SyncCommandOptions options, CancellationToken ct) {
		var scope = ResolveEffectiveScope(options.Scope);
		if (options.WithDbUpdate) {
			var dbExit = await RunDbUpdateAsync(new DbUpdateCommandOptions { Scope = scope }, ct).ConfigureAwait(false);
			if (dbExit != ExitCodes.Ok) {
				return dbExit;
			}
		}

		try {
			var isUserScope = scope == TargetScope.User;
			var (config, paths, allowlist) = LoadPolicyContext(scope);
			var catalog = ResolveCatalog(options.CatalogPath, config.CatalogPath);
			var ledger = StateLedgerStore.LoadOrEmpty(paths.StateFile);
			var disabled = ToSet(config.DisabledAdapters);

			var summary = services.Orchestrator.Apply(
				catalog,
				config.Policy,
				allowlist,
				scope,
				ledger,
				paths.BaselineDir,
				targetFilter: null,
				disabledAdapters: disabled);

			services.StateLedgerStore.Save(paths.StateFile, summary.UpdatedLedger, isUserScope);

			if (!options.Quiet) {
				stdOut.WriteLine($"Sync completed (catalog serial {summary.CatalogSerial}, failures: {summary.HasFailures}).");
			}

			return summary.HasFailures ? ExitCodes.Error : ExitCodes.Ok;
		}
		catch (ElevationRequiredException ex) {
			stdErr.WriteLine($"Elevation required: {ex.Message}");
			return ExitCodes.ElevationRequired;
		}
		catch (CatalogIntegrityException ex) {
			stdErr.WriteLine($"Catalog error: {ex.Message}");
			return ExitCodes.Error;
		}
	}

	public int RunVerify(VerifyCommandOptions options) {
		try {
			var sysState = StateLedgerStore.LoadOrEmpty(services.SystemPaths.StateFile);
			var usrState = StateLedgerStore.LoadOrEmpty(services.UserPaths.StateFile);
			var hasEverApplied = sysState.LastSyncAt is not null || usrState.LastSyncAt is not null;

			var sysExists = File.Exists(services.SystemPaths.ConfigFile);
			var usrExists = File.Exists(services.UserPaths.ConfigFile);
			var sysCfg = ConfigStore.LoadOrDefault(services.SystemPaths.ConfigFile);
			var usrCfg = ConfigStore.LoadOrDefault(services.UserPaths.ConfigFile);

			var activeConfig = sysExists ? sysCfg : (usrExists ? usrCfg : UserConfig.Default);
			var allowlist = ConfigStore.MergeAllowlists(sysCfg.Allowlist, usrCfg.Allowlist);
			var catalog = ResolveCatalog(options.CatalogPath, activeConfig.CatalogPath);
			var targetFilter = ToSet(options.Targets);
			var disabled = ToSet(activeConfig.DisabledAdapters);

			var summary = services.Orchestrator.Verify(
				catalog,
				activeConfig.Policy,
				allowlist,
				hasEverApplied,
				targetFilter,
				disabled);

			if (IsJson(options.Format)) {
				stdOut.WriteLine(JsonSerializer.Serialize(summary, CoreJsonContext.Default.VerifySummary));
			}
			else {
				if (!summary.HasEverApplied) {
					stdOut.WriteLine("Notice: RevokeCNCerts has not been applied on this machine yet; showing read-only baseline check against the default 'balanced' policy.");
				}

				stdOut.WriteLine($"Verify (catalog serial {summary.CatalogSerial}, platform {summary.Platform}):");
				foreach (var res in summary.Results) {
					stdOut.WriteLine($"  - {res.Instance.DisplayName} [{res.Instance.AdapterId}]: {res.Status} (covered={res.CoveredSha256.Count}, missing={res.MissingSha256.Count}, unsupported={res.UnsupportedSha256.Count})");
					if (!string.IsNullOrEmpty(res.Reason)) {
						stdOut.WriteLine($"    Detail: {res.Reason}");
					}
				}
			}

			return summary.ExitCode;
		}
		catch (CatalogIntegrityException ex) {
			stdErr.WriteLine($"Catalog error: {ex.Message}");
			return ExitCodes.Error;
		}
	}

	public int RunRestore(RestoreCommandOptions options) {
		try {
			var scope = ResolveEffectiveScope(options.Scope);
			var isUserScope = scope == TargetScope.User;
			var paths = isUserScope ? services.UserPaths : services.SystemPaths;
			var ledger = StateLedgerStore.LoadOrEmpty(paths.StateFile);

			var summary = services.Orchestrator.Restore(scope, ledger, paths.BaselineDir, options.RawBaseline, options.Force);
			services.StateLedgerStore.Save(paths.StateFile, summary.UpdatedLedger, isUserScope);

			var schedStatus = services.ScheduleEngine.Remove(scope);
			stdOut.WriteLine($"Restore completed ({summary.RestoredAdapterKeys.Count} target(s) restored).");
			stdOut.WriteLine($"Scheduled sync cleanup ({schedStatus.Backend}): {schedStatus.Details ?? "removed"}");

			foreach (var err in summary.Errors) {
				stdErr.WriteLine($"Restore error: {err}");
			}

			return summary.HasFailures ? ExitCodes.Error : ExitCodes.Ok;
		}
		catch (ElevationRequiredException ex) {
			stdErr.WriteLine($"Elevation required: {ex.Message}");
			return ExitCodes.ElevationRequired;
		}
	}

	public async Task<int> RunDbUpdateAsync(DbUpdateCommandOptions options, CancellationToken ct) {
		try {
			var scope = ResolveEffectiveScope(options.Scope);
			var (config, paths, _) = LoadPolicyContext(scope);
			if (scope == TargetScope.System && !services.PrivilegeChecker.IsElevated()) {
				stdErr.WriteLine("Elevation required: Updating system catalog requires Administrator / root privileges.");
				return ExitCodes.ElevationRequired;
			}

			var currentSerial = TryGetCatalogSerial(paths.CatalogDir);
			var keyTable = new Dictionary<string, string>(CatalogSignatureVerifier.BuiltInOfficialPublicKeys, StringComparer.Ordinal);
			if (!string.IsNullOrWhiteSpace(config.CatalogPublicKeyPem)) {
				keyTable["custom"] = config.CatalogPublicKeyPem;
			}

			var client = services.HttpClientFactory(config.Proxy);
			try {
				var updater = new CatalogUpdater(client);
				var result = await updater.UpdateAsync(
					new Uri(config.CatalogUrl),
					paths.CatalogDir,
					currentSerial,
					new CatalogUpdateOptions(keyTable, config.VerifySignature, options.AllowDowngrade),
					ct).ConfigureAwait(false);

				foreach (var warning in result.Warnings) {
					stdErr.WriteLine($"Warning: {warning}");
				}

				stdOut.WriteLine(result.Updated
					? $"Catalog updated: serial {result.PreviousSerial} -> {result.NewSerial} ({result.ActiveCatalogDir})"
					: $"Catalog is already up to date (serial {result.NewSerial}).");
				return ExitCodes.Ok;
			}
			finally {
				if (client is IDisposable disposable) {
					disposable.Dispose();
				}
			}
		}
		catch (CatalogSecurityException ex) {
			stdErr.WriteLine($"Signature verification failed: {ex.Message}");
			return ExitCodes.Error;
		}
		catch (CatalogDowngradeException ex) {
			stdErr.WriteLine($"Downgrade rejected: {ex.Message}");
			return ExitCodes.Error;
		}
		catch (CatalogIntegrityException ex) {
			stdErr.WriteLine($"Catalog integrity error: {ex.Message}");
			return ExitCodes.Error;
		}
		catch (HttpRequestException ex) {
			stdErr.WriteLine($"Network error during db update: {ex.Message}");
			return ExitCodes.Error;
		}
	}

	public int RunDbCheck(string? explicitCatalogPath) {
		try {
			var scope = ResolveEffectiveScope(null);
			var (config, _, _) = LoadPolicyContext(scope);
			var catalog = ResolveCatalog(explicitCatalogPath, config.CatalogPath);
			stdOut.WriteLine($"Catalog OK: serial={catalog.Index.Serial}, entries={catalog.Entries.Count}, path={catalog.CatalogDirectory}");
			return ExitCodes.Ok;
		}
		catch (CatalogIntegrityException ex) {
			stdErr.WriteLine($"Catalog verification failed: {ex.Message}");
			return ExitCodes.Error;
		}
	}

	public int RunDbList(DbListCommandOptions options) {
		try {
			var scope = ResolveEffectiveScope(null);
			var (config, _, _) = LoadPolicyContext(scope);
			var catalog = ResolveCatalog(options.CatalogPath, config.CatalogPath);

			foreach (var item in catalog.Entries) {
				var m = item.Metadata;
				if (!string.IsNullOrWhiteSpace(options.Region)
					&& !string.Equals(m.Region.ToString(), options.Region, StringComparison.OrdinalIgnoreCase)) {
					continue;
				}

				if (!string.IsNullOrWhiteSpace(options.Category)
					&& !string.Equals(m.Category.ToString(), options.Category, StringComparison.OrdinalIgnoreCase)) {
					continue;
				}

				stdOut.WriteLine($"{m.Id,-28} {m.Region,-16} {m.Category,-16} {m.Severity,-8} {m.Org} ({m.Sha256[..12]}...)");
			}

			return ExitCodes.Ok;
		}
		catch (CatalogIntegrityException ex) {
			stdErr.WriteLine($"Catalog error: {ex.Message}");
			return ExitCodes.Error;
		}
	}

	public int RunSchedule(string action, TargetScope? scopeOverride) {
		var scope = ResolveEffectiveScope(scopeOverride);
		if (scope == TargetScope.System && !services.PrivilegeChecker.IsElevated() && !string.Equals(action, "status", StringComparison.OrdinalIgnoreCase)) {
			stdErr.WriteLine("Elevation required for system-scope schedule changes.");
			return ExitCodes.ElevationRequired;
		}

		try {
			var exePath = Environment.ProcessPath ?? "revokecncerts";
			var status = action.ToUpperInvariant() switch {
				"INSTALL" => services.ScheduleEngine.Install(exePath, scope),
				"REMOVE" => services.ScheduleEngine.Remove(scope),
				"STATUS" => services.ScheduleEngine.GetStatus(scope),
				_ => throw new ArgumentException($"Unknown schedule action '{action}'.")
			};

			stdOut.WriteLine($"Schedule [{status.Backend}]: installed={status.Installed} ({status.Details})");
			return ExitCodes.Ok;
		}
		catch (AdapterOperationException ex) {
			stdErr.WriteLine($"Schedule error: {ex.Message}");
			return ExitCodes.Error;
		}
		catch (ArgumentException ex) {
			stdErr.WriteLine(ex.Message);
			return ExitCodes.Error;
		}
	}

	public int RunExportNixos(ExportCommandOptions options) {
		try {
			var scope = ResolveEffectiveScope(options.Scope);
			var (config, _, allowlist) = LoadPolicyContext(scope);
			var policy = MergePolicy(config.Policy, options);
			var catalog = ResolveCatalog(options.CatalogPath, config.CatalogPath);
			var selected = RevocationSelector.Select(catalog, policy, allowlist, "linux", DateTimeOffset.UtcNow);
			var nix = DeclarativeGeneratorEngine.GenerateNixOsModule(selected, catalog.Index.Serial);

			if (!string.IsNullOrWhiteSpace(options.OutputPath)) {
				var dir = Path.GetDirectoryName(options.OutputPath);
				if (!string.IsNullOrEmpty(dir)) {
					Directory.CreateDirectory(dir);
				}

				File.WriteAllText(options.OutputPath, nix, Utf8NoBom);
				stdOut.WriteLine($"Exported NixOS module to {options.OutputPath} ({selected.Count} entries, serial {catalog.Index.Serial}).");
			}
			else {
				stdOut.Write(nix);
			}

			return ExitCodes.Ok;
		}
		catch (CatalogIntegrityException ex) {
			stdErr.WriteLine($"Catalog error: {ex.Message}");
			return ExitCodes.Error;
		}
	}

	public int RunExportBundle(ExportCommandOptions options) {
		try {
			var scope = ResolveEffectiveScope(options.Scope);
			var isUserScope = scope == TargetScope.User;
			var (config, paths, allowlist) = LoadPolicyContext(scope);
			var policy = MergePolicy(config.Policy, options);
			var catalog = ResolveCatalog(options.CatalogPath, config.CatalogPath);
			var selected = RevocationSelector.Select(catalog, policy, allowlist, services.PlatformKey, DateTimeOffset.UtcNow);
			var revokedSet = new HashSet<string>(selected.Select(static s => s.Metadata.Sha256), StringComparer.OrdinalIgnoreCase);
			var outPath = string.IsNullOrWhiteSpace(options.OutputPath) ? paths.ManagedBundleFile : options.OutputPath;

			var res = services.CaBundleEngine.BuildFilteredBundle(catalog.BaseRootsPemPath, revokedSet, outPath, isUserScope);
			stdOut.WriteLine($"Exported CA bundle to {res.OutputPath} (base={res.BaseCount}, removed={res.RemovedCount}, output={res.OutputCount}).");
			return ExitCodes.Ok;
		}
		catch (CatalogIntegrityException ex) {
			stdErr.WriteLine($"Catalog error: {ex.Message}");
			return ExitCodes.Error;
		}
	}

	private TargetScope ResolveEffectiveScope(TargetScope? requested) =>
		requested ?? (services.PrivilegeChecker.IsElevated() ? TargetScope.All : TargetScope.User);

	private (UserConfig Config, ScopedPaths Paths, AllowlistConfig Allowlist) LoadPolicyContext(TargetScope scope) {
		var sysCfg = ConfigStore.LoadOrDefault(services.SystemPaths.ConfigFile);
		var usrCfg = ConfigStore.LoadOrDefault(services.UserPaths.ConfigFile);

		if (scope == TargetScope.User) {
			return (usrCfg, services.UserPaths, usrCfg.Allowlist);
		}

		var unionAllowlist = ConfigStore.MergeAllowlists(sysCfg.Allowlist, usrCfg.Allowlist);
		return (sysCfg, services.SystemPaths, unionAllowlist);
	}

	private LoadedCatalog ResolveCatalog(string? explicitPath, string? configCatalogPath) =>
		CatalogLoader.ResolveHighestValidCatalog(
			explicitPath,
			configCatalogPath,
			[services.SystemPaths.CatalogDir, services.UserPaths.CatalogDir, services.BinarySiblingCatalogDir]);

	private static int TryGetCatalogSerial(string catalogDir) {
		if (!Directory.Exists(catalogDir)) {
			return 0;
		}

		try {
			return CatalogLoader.LoadAndVerify(catalogDir).Index.Serial;
		}
		catch (CatalogIntegrityException) {
			return 0;
		}
		catch (IOException) {
			return 0;
		}
	}

	private static DesiredPolicy MergePolicy(DesiredPolicy basePolicy, PolicyCommandOptions options) =>
		new(
			Preset: string.IsNullOrWhiteSpace(options.Preset) ? basePolicy.Preset : options.Preset,
			IncludeHkMo: options.IncludeHkMo ?? basePolicy.IncludeHkMo,
			IncludeLocalCa: options.IncludeLocalCa ?? basePolicy.IncludeLocalCa,
			IncludeGlobalMalicious: options.IncludeGlobalMalicious ?? basePolicy.IncludeGlobalMalicious,
			CodeSigning: options.CodeSigning ?? basePolicy.CodeSigning,
			IncludeExpired: options.IncludeExpired ?? basePolicy.IncludeExpired);

	private static HashSet<string>? ToSet(IReadOnlyList<string> items) =>
		items.Count == 0 ? null : new HashSet<string>(items, StringComparer.OrdinalIgnoreCase);

	private static bool IsJson(string format) =>
		string.Equals(format, "json", StringComparison.OrdinalIgnoreCase);
}