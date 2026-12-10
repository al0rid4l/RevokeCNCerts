using System.Text;
using System.Text.Json;

using RestFetch;

using RevokeCNCerts.Cli.Composition;
using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Orchestration;
using RevokeCNCerts.Core.Serialization;
using RevokeCNCerts.Core.Storage;
using RevokeCNCerts.Engines.Declarative;

namespace RevokeCNCerts.Cli.Commands;

internal sealed class CommandRunner(
	AppServices services,
	TextWriter stdOut,
	TextWriter stdErr,
	bool? isNonInteractive = null,
	Func<string, bool>? confirmPrompt = null) {
	private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
	private readonly IFileOwnershipRestorer _ownershipRestorer = services.OwnershipRestorer ?? NoOpFileOwnershipRestorer.Instance;

	public AppServices Services => services;

	public int RunPlan(PolicyCommandOptions options) {
		try {
			var scope = ResolveEffectiveScope(options.Scope);
			var (config, paths, allowlist) = LoadPolicyContext(scope);
			ApplyBrowserPolicySetting(options.ForceBrowserPolicy || config.ForceBrowserPolicy);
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
			return Fail($"Catalog error: {ex.Message}");
		}
		catch (JsonException ex) {
			return Fail($"Configuration/state JSON error: {ex.Message}");
		}
		catch (ArgumentException ex) {
			return Fail($"Invalid policy option: {ex.Message}");
		}
		catch (IOException ex) {
			return Fail($"I/O error: {ex.Message}");
		}
		catch (UnauthorizedAccessException ex) {
			return Fail($"Permission denied: {ex.Message}");
		}
	}

	public int RunApply(ApplyCommandOptions options) {
		try {
			var scope = ResolveEffectiveScope(options.Scope);
			var isUserScope = scope == TargetScope.User;
			if (!isUserScope && !services.PrivilegeChecker.IsElevated()) {
				stdErr.WriteLine($"Elevation required: Administrator / root privileges are required for --scope {scope.ToString().ToLowerInvariant()}.");
				return ExitCodes.ElevationRequired;
			}

			var (config, paths, allowlist) = LoadPolicyContext(scope);
			ApplyBrowserPolicySetting(options.ForceBrowserPolicy || config.ForceBrowserPolicy);
			var policy = MergePolicy(config.Policy, options);
			var catalog = ResolveCatalog(options.CatalogPath, config.CatalogPath);
			var ledger = StateLedgerStore.LoadOrEmpty(paths.StateFile);
			var targetFilter = ToSet(options.Targets);
			var disabled = ToSet(config.DisabledAdapters);

			if (!options.Yes) {
				var nonInteractive = isNonInteractive ?? Console.IsInputRedirected;
				if (nonInteractive && confirmPrompt is null) {
					return Fail("Refusing non-interactive apply without --yes. Run 'revokecncerts plan' to review changes, then re-run with --yes.");
				}

				var preview = services.Orchestrator.Plan(catalog, policy, allowlist, scope, ledger, targetFilter, disabled);
				stdOut.WriteLine($"Planned changes (catalog serial {preview.CatalogSerial}, scope {scope}, {preview.Plans.Count} target(s)):");
				foreach (var p in preview.Plans) {
					stdOut.WriteLine($"  - {p.Instance.DisplayName}: +{p.ToAddSha256.Count} add, -{p.ToRemoveSha256.Count} remove, !{p.UnsupportedSha256.Count} unsupported");
				}

				var accepted = confirmPrompt is not null
					? confirmPrompt("Proceed with apply? [y/N]: ")
					: PromptYesNo("Proceed with apply? [y/N]: ");
				if (!accepted) {
					stdOut.WriteLine("Apply canceled.");
					return ExitCodes.Ok;
				}
			}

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
				var updatedConfig = config with {
					Policy = policy,
					ForceBrowserPolicy = options.ForceBrowserPolicy || config.ForceBrowserPolicy
				};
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
			return Fail($"Catalog error: {ex.Message}");
		}
		catch (JsonException ex) {
			return Fail($"Configuration/state JSON error: {ex.Message}");
		}
		catch (ArgumentException ex) {
			return Fail($"Invalid policy option: {ex.Message}");
		}
		catch (IOException ex) {
			return Fail($"I/O error: {ex.Message}");
		}
		catch (UnauthorizedAccessException ex) {
			return Fail($"Permission denied: {ex.Message}");
		}
	}

	public async Task<int> RunSyncAsync(SyncCommandOptions options, CancellationToken ct) {
		var scope = ResolveEffectiveScope(options.Scope);
		if (options.WithDbUpdate) {
			var dbExit = await RunDbUpdateAsync(new DbUpdateCommandOptions { Scope = scope, Proxy = options.Proxy }, ct).ConfigureAwait(false);
			if (dbExit != ExitCodes.Ok) {
				return dbExit;
			}
		}

		try {
			var isUserScope = scope == TargetScope.User;
			var (config, paths, allowlist) = LoadPolicyContext(scope);
			ApplyBrowserPolicySetting(config.ForceBrowserPolicy);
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
			return Fail($"Catalog error: {ex.Message}");
		}
		catch (JsonException ex) {
			return Fail($"Configuration/state JSON error: {ex.Message}");
		}
		catch (ArgumentException ex) {
			return Fail($"Invalid policy option: {ex.Message}");
		}
		catch (IOException ex) {
			return Fail($"I/O error: {ex.Message}");
		}
		catch (UnauthorizedAccessException ex) {
			return Fail($"Permission denied: {ex.Message}");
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
			ApplyBrowserPolicySetting(activeConfig.ForceBrowserPolicy);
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
			return Fail($"Catalog error: {ex.Message}");
		}
		catch (JsonException ex) {
			return Fail($"Configuration/state JSON error: {ex.Message}");
		}
		catch (ArgumentException ex) {
			return Fail($"Invalid policy option: {ex.Message}");
		}
		catch (IOException ex) {
			return Fail($"I/O error: {ex.Message}");
		}
		catch (UnauthorizedAccessException ex) {
			return Fail($"Permission denied: {ex.Message}");
		}
	}

	public int RunRestore(RestoreCommandOptions options) {
		try {
			var scope = ResolveEffectiveScope(options.Scope);
			if (scope is TargetScope.System or TargetScope.All && !services.PrivilegeChecker.IsElevated()) {
				stdErr.WriteLine($"Elevation required: Administrator / root privileges are required to restore --scope {scope.ToString().ToLowerInvariant()}.");
				return ExitCodes.ElevationRequired;
			}

			var totalRestored = 0;
			var allErrors = new List<string>();

			if (scope is TargetScope.System or TargetScope.All || services.PrivilegeChecker.IsElevated()) {
				var sysLedger = StateLedgerStore.LoadOrEmpty(services.SystemPaths.StateFile);
				var sysCfg = ConfigStore.LoadOrDefault(services.SystemPaths.ConfigFile);
				var hadForcedChromium = sysCfg.ForceBrowserPolicy
					|| sysLedger.Adapters.Values.Any(static e =>
						string.Equals(e.AdapterId, "browser-chromium", StringComparison.Ordinal)
						&& e.OwnedSha256.Count > 0);
				ApplyBrowserPolicySetting(hadForcedChromium);
				if (sysLedger.Adapters.Count > 0) {
					var sysSummary = services.Orchestrator.Restore(scope, sysLedger, services.SystemPaths.BaselineDir, options.RawBaseline, options.Force);
					if (sysSummary.RestoredAdapterKeys.Count > 0 || sysSummary.HasFailures) {
						services.StateLedgerStore.Save(services.SystemPaths.StateFile, sysSummary.UpdatedLedger, isUserScope: false);
					}

					totalRestored += sysSummary.RestoredAdapterKeys.Count;
					allErrors.AddRange(sysSummary.Errors);
				}
			}

			if (scope is TargetScope.User or TargetScope.All) {
				var usrLedger = StateLedgerStore.LoadOrEmpty(services.UserPaths.StateFile);
				if (usrLedger.Adapters.Count > 0) {
					var usrSummary = services.Orchestrator.Restore(TargetScope.User, usrLedger, services.UserPaths.BaselineDir, options.RawBaseline, options.Force);
					services.StateLedgerStore.Save(services.UserPaths.StateFile, usrSummary.UpdatedLedger, isUserScope: true);
					totalRestored += usrSummary.RestoredAdapterKeys.Count;
					allErrors.AddRange(usrSummary.Errors);
				}
			}

			stdOut.WriteLine($"Restore completed ({totalRestored} target(s) restored).");
			foreach (var err in allErrors) {
				stdErr.WriteLine($"Restore error: {err}");
			}

			if (allErrors.Count == 0) {
				var schedStatus = services.ScheduleEngine.Remove(scope);
				stdOut.WriteLine($"Scheduled sync cleanup ({schedStatus.Backend}): {schedStatus.Details ?? "removed"}");
			}
			else {
				stdErr.WriteLine("Scheduled sync task was retained because restore reported errors; resolve errors and re-run restore.");
			}

			return allErrors.Count > 0 ? ExitCodes.Error : ExitCodes.Ok;
		}
		catch (ElevationRequiredException ex) {
			stdErr.WriteLine($"Elevation required: {ex.Message}");
			return ExitCodes.ElevationRequired;
		}
		catch (JsonException ex) {
			return Fail($"State JSON error: {ex.Message}");
		}
		catch (IOException ex) {
			return Fail($"I/O error: {ex.Message}");
		}
		catch (UnauthorizedAccessException ex) {
			return Fail($"Permission denied: {ex.Message}");
		}
	}

	public async Task<int> RunDbUpdateAsync(DbUpdateCommandOptions options, CancellationToken ct) {
		try {
			var scope = ResolveEffectiveScope(options.Scope);
			var isUserScope = scope == TargetScope.User;
			if (!isUserScope && !services.PrivilegeChecker.IsElevated()) {
				stdErr.WriteLine("Elevation required: Updating system catalog requires Administrator / root privileges.");
				return ExitCodes.ElevationRequired;
			}

			var (config, paths, _) = LoadPolicyContext(scope);
			var currentSerial = TryGetCatalogSerial(paths.CatalogDir);
			var baseUri = new Uri(config.CatalogUrl);
			var effectiveProxy = string.IsNullOrWhiteSpace(options.Proxy) ? config.Proxy : options.Proxy;

			var client = services.HttpClientFactory(baseUri, effectiveProxy);
			try {
				var updater = new CatalogUpdater(client, _ownershipRestorer);
				var result = await updater.UpdateAsync(
					baseUri,
					paths.CatalogDir,
					currentSerial,
					new CatalogUpdateOptions(
						CatalogSignatureVerifier.BuiltInOfficialPublicKeys,
						config.VerifySignature,
						options.AllowDowngrade,
						CustomPublicKeyPem: config.CatalogPublicKeyPem,
						IsUserScope: isUserScope),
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
			return Fail($"Signature verification failed: {ex.Message}");
		}
		catch (CatalogDowngradeException ex) {
			return Fail($"Downgrade rejected: {ex.Message}");
		}
		catch (CatalogIntegrityException ex) {
			return Fail($"Catalog integrity error: {ex.Message}");
		}
		catch (RestFetchException ex) {
			return Fail($"HTTP client error during db update: {ex.Message}");
		}
		catch (HttpRequestException ex) {
			return Fail($"Network error during db update: {ex.Message}");
		}
		catch (UriFormatException ex) {
			return Fail($"Invalid catalog URL: {ex.Message}");
		}
		catch (OperationCanceledException) {
			return Fail("Catalog update canceled or timed out.");
		}
		catch (JsonException ex) {
			return Fail($"Configuration JSON error: {ex.Message}");
		}
		catch (IOException ex) {
			return Fail($"I/O error during db update: {ex.Message}");
		}
		catch (UnauthorizedAccessException ex) {
			return Fail($"Permission denied during db update: {ex.Message}");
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
			return Fail($"Catalog verification failed: {ex.Message}");
		}
		catch (JsonException ex) {
			return Fail($"Configuration JSON error: {ex.Message}");
		}
		catch (IOException ex) {
			return Fail($"I/O error: {ex.Message}");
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
					&& !MatchesEnumFilter(m.Region.ToString(), options.Region)) {
					continue;
				}

				if (!string.IsNullOrWhiteSpace(options.Category)
					&& !MatchesEnumFilter(m.Category.ToString(), options.Category)) {
					continue;
				}

				stdOut.WriteLine($"{m.Id,-28} {m.Region,-16} {m.Category,-16} {m.Severity,-8} {m.Org} ({m.Sha256[..12]}...)");
			}

			return ExitCodes.Ok;
		}
		catch (CatalogIntegrityException ex) {
			return Fail($"Catalog error: {ex.Message}");
		}
		catch (JsonException ex) {
			return Fail($"Configuration JSON error: {ex.Message}");
		}
	}

	internal static bool MatchesEnumFilter(ReadOnlySpan<char> enumName, ReadOnlySpan<char> filter) {
		var i = 0;
		var j = 0;
		while (true) {
			while (i < enumName.Length && enumName[i] is '_' or '-') {
				i++;
			}

			while (j < filter.Length && filter[j] is '_' or '-' or ' ') {
				j++;
			}

			if (i == enumName.Length || j == filter.Length) {
				return i == enumName.Length && j == filter.Length;
			}

			if (char.ToUpperInvariant(enumName[i]) != char.ToUpperInvariant(filter[j])) {
				return false;
			}

			i++;
			j++;
		}
	}

	public int RunSchedule(string action, TargetScope? scopeOverride) {
		var scope = ResolveEffectiveScope(scopeOverride);
		if (scope is TargetScope.System or TargetScope.All
			&& !services.PrivilegeChecker.IsElevated()
			&& !string.Equals(action, "status", StringComparison.OrdinalIgnoreCase)) {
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
			return Fail($"Schedule error: {ex.Message}");
		}
		catch (ArgumentException ex) {
			return Fail(ex.Message);
		}
		catch (IOException ex) {
			return Fail($"I/O error: {ex.Message}");
		}
		catch (UnauthorizedAccessException ex) {
			return Fail($"Permission denied: {ex.Message}");
		}
	}

	public int RunExportNixos(ExportCommandOptions options) {
		try {
			var scope = ResolveEffectiveScope(options.Scope);
			var isUserScope = scope == TargetScope.User;
			var (config, _, allowlist) = LoadPolicyContext(scope);
			var policy = MergePolicy(config.Policy, options);
			var catalog = ResolveCatalog(options.CatalogPath, config.CatalogPath);
			var selected = RevocationSelector.Select(catalog, policy, allowlist, "linux", DateTimeOffset.UtcNow);
			var nix = DeclarativeGeneratorEngine.GenerateNixOsModule(selected, catalog.Index.Serial);

			if (!string.IsNullOrWhiteSpace(options.OutputPath)) {
				var dir = Path.GetDirectoryName(options.OutputPath);
				if (!string.IsNullOrEmpty(dir)) {
					FileOwnershipHelper.EnsureUserDirectoryOwned(dir, _ownershipRestorer, isUserScope);
				}

				var tmpPath = options.OutputPath + ".tmp." + Guid.NewGuid().ToString("N");
				File.WriteAllText(tmpPath, nix, Utf8NoBom);
				File.Move(tmpPath, options.OutputPath, overwrite: true);
				if (isUserScope) {
					_ownershipRestorer.RestoreUserOwnershipIfSudo(options.OutputPath);
				}

				stdOut.WriteLine($"Exported NixOS module to {options.OutputPath} ({selected.Count} entries, serial {catalog.Index.Serial}).");
			}
			else {
				stdOut.Write(nix);
			}

			return ExitCodes.Ok;
		}
		catch (CatalogIntegrityException ex) {
			return Fail($"Catalog error: {ex.Message}");
		}
		catch (JsonException ex) {
			return Fail($"Configuration JSON error: {ex.Message}");
		}
		catch (ArgumentException ex) {
			return Fail($"Invalid policy option: {ex.Message}");
		}
		catch (IOException ex) {
			return Fail($"I/O error: {ex.Message}");
		}
		catch (UnauthorizedAccessException ex) {
			return Fail($"Permission denied: {ex.Message}");
		}
	}

	public int RunExportBundle(ExportCommandOptions options) {
		try {
			var scope = ResolveEffectiveScope(options.Scope);
			var isUserScope = scope == TargetScope.User;
			var (config, paths, allowlist) = LoadPolicyContext(scope);
			ApplyBrowserPolicySetting(options.ForceBrowserPolicy || config.ForceBrowserPolicy);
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
			return Fail($"Catalog error: {ex.Message}");
		}
		catch (JsonException ex) {
			return Fail($"Configuration JSON error: {ex.Message}");
		}
		catch (ArgumentException ex) {
			return Fail($"Invalid policy option: {ex.Message}");
		}
		catch (IOException ex) {
			return Fail($"I/O error: {ex.Message}");
		}
		catch (UnauthorizedAccessException ex) {
			return Fail($"Permission denied: {ex.Message}");
		}
	}

	public int RunAllowlistList(AllowlistCommandOptions options) {
		try {
			var scope = options.Scope ?? TargetScope.All;
			AllowlistConfig effective;
			string sourceLabel;
			if (scope == TargetScope.User) {
				effective = ConfigStore.LoadOrDefault(services.UserPaths.ConfigFile).Allowlist;
				sourceLabel = $"user ({services.UserPaths.ConfigFile})";
			}
			else if (scope == TargetScope.System) {
				effective = ConfigStore.LoadOrDefault(services.SystemPaths.ConfigFile).Allowlist;
				sourceLabel = $"system ({services.SystemPaths.ConfigFile})";
			}
			else {
				var sys = ConfigStore.LoadOrDefault(services.SystemPaths.ConfigFile).Allowlist;
				var usr = ConfigStore.LoadOrDefault(services.UserPaths.ConfigFile).Allowlist;
				effective = ConfigStore.MergeAllowlists(sys, usr);
				sourceLabel = $"effective union (system + user)";
			}

			if (IsJson(options.Format)) {
				stdOut.WriteLine(JsonSerializer.Serialize(effective, CoreJsonContext.Default.AllowlistConfig));
			}
			else {
				stdOut.WriteLine($"Allowlist [{sourceLabel}]:");
				stdOut.WriteLine($"  SHA-256 ({effective.Sha256.Count}):");
				foreach (var sha in effective.Sha256) {
					stdOut.WriteLine($"    - {sha}");
				}

				stdOut.WriteLine($"  Organizations ({effective.Orgs.Count}):");
				foreach (var org in effective.Orgs) {
					stdOut.WriteLine($"    - {org}");
				}
			}

			return ExitCodes.Ok;
		}
		catch (JsonException ex) {
			return Fail($"Configuration JSON error: {ex.Message}");
		}
		catch (IOException ex) {
			return Fail($"I/O error: {ex.Message}");
		}
	}

	public int RunAllowlistAdd(AllowlistCommandOptions options) =>
		MutateAllowlist(options, isAdd: true);

	public int RunAllowlistRemove(AllowlistCommandOptions options) =>
		MutateAllowlist(options, isAdd: false);

	private int MutateAllowlist(AllowlistCommandOptions options, bool isAdd) {
		try {
			if (options.Sha256.Count == 0 && options.Orgs.Count == 0) {
				return Fail("Specify at least one --sha256 or --org value.");
			}

			var normalizedShas = new List<string>(options.Sha256.Count);
			foreach (var raw in options.Sha256) {
				var hex = raw.Trim().Replace(":", "", StringComparison.Ordinal).ToLowerInvariant();
				if (hex.Length != 64 || !hex.All(Uri.IsHexDigit)) {
					return Fail($"Invalid SHA-256 fingerprint '{raw}': expected 64 hexadecimal characters.");
				}

				normalizedShas.Add(hex);
			}

			var normalizedOrgs = options.Orgs
				.Select(static o => o.Trim())
				.Where(static o => o.Length > 0)
				.ToList();

			var scope = ResolveEffectiveScope(options.Scope);
			var isUserScope = scope == TargetScope.User;
			if (!isUserScope && !services.PrivilegeChecker.IsElevated()) {
				stdErr.WriteLine("Elevation required: modifying system allowlist requires administrator / root privileges (or pass --scope user).");
				return ExitCodes.ElevationRequired;
			}

			var paths = isUserScope ? services.UserPaths : services.SystemPaths;
			var cfg = ConfigStore.LoadOrDefault(paths.ConfigFile);
			var shaSet = new HashSet<string>(cfg.Allowlist.Sha256, StringComparer.OrdinalIgnoreCase);
			var orgSet = new HashSet<string>(cfg.Allowlist.Orgs, StringComparer.OrdinalIgnoreCase);

			var changed = 0;
			foreach (var sha in normalizedShas) {
				if (isAdd ? shaSet.Add(sha) : shaSet.Remove(sha)) {
					changed++;
				}
			}

			foreach (var org in normalizedOrgs) {
				if (isAdd ? orgSet.Add(org) : orgSet.Remove(org)) {
					changed++;
				}
			}

			var updatedAllowlist = new AllowlistConfig(
				[.. shaSet.OrderBy(static s => s, StringComparer.OrdinalIgnoreCase)],
				[.. orgSet.OrderBy(static o => o, StringComparer.OrdinalIgnoreCase)]);
			services.ConfigStore.Save(paths.ConfigFile, cfg with { Allowlist = updatedAllowlist }, isUserScope);

			var verb = isAdd ? "Added" : "Removed";
			stdOut.WriteLine($"{verb} {changed} allowlist item(s) in {paths.ConfigFile} (total: {updatedAllowlist.Sha256.Count} sha256, {updatedAllowlist.Orgs.Count} orgs).");
			return ExitCodes.Ok;
		}
		catch (JsonException ex) {
			return Fail($"Configuration JSON error: {ex.Message}");
		}
		catch (IOException ex) {
			return Fail($"I/O error: {ex.Message}");
		}
		catch (UnauthorizedAccessException ex) {
			return Fail($"Permission denied: {ex.Message}");
		}
	}

	private void ApplyBrowserPolicySetting(bool forceBrowserPolicy) {
		if (services.BrowserPolicyOptions is not null) {
			services.BrowserPolicyOptions.ForceBrowserPolicy = forceBrowserPolicy;
		}
	}

	private int Fail(string message) {
		stdErr.WriteLine(message);
		return ExitCodes.Error;
	}

	private bool PromptYesNo(string prompt) {
		stdOut.Write(prompt);
		stdOut.Flush();
		var line = Console.ReadLine()?.Trim();
		return string.Equals(line, "y", StringComparison.OrdinalIgnoreCase)
			|| string.Equals(line, "yes", StringComparison.OrdinalIgnoreCase);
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

	private LoadedCatalog ResolveCatalog(string? explicitPath, string? configCatalogPath) {
		var catalog = CatalogLoader.ResolveHighestValidCatalog(
			explicitPath,
			configCatalogPath,
			[services.SystemPaths.CatalogDir, services.UserPaths.CatalogDir, services.BinarySiblingCatalogDir]);
		if (services.RuntimeBundleContext is not null) {
			services.RuntimeBundleContext.ActiveBaseRootsPemPath = catalog.BaseRootsPemPath;
		}

		return catalog;
	}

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