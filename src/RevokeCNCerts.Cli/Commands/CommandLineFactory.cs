using System.Reflection;

using RevokeCNCerts.Core.Models;

using XenoAtom.CommandLine;

namespace RevokeCNCerts.Cli.Commands;

internal static class CommandLineFactory {
	public static CommandApp Create(CommandRunner runner, Func<CancellationToken, Task<int>>? interactiveHandler = null) {
		var interactive = false;
		var app = new CommandApp("revokecncerts", "Cross-platform certificate distrust tool (RevokeChinaCerts successor)") {
			new HelpOption(),
			new VersionOption(ResolveVersion()),
			new CompletionCommands(),
			{ "interactive", "Launch interactive setup wizard", v => interactive = v is not null }
		};

		app.Add(BuildPlanCommand(runner));
		app.Add(BuildApplyCommand(runner));
		app.Add(BuildSyncCommand(runner));
		app.Add(BuildVerifyCommand(runner));
		app.Add(BuildRestoreCommand(runner));
		app.Add(BuildDbCommand(runner));
		app.Add(BuildAllowlistCommand(runner));
		app.Add(BuildScheduleCommand(runner));
		app.Add(BuildExportCommand(runner));

		app.Add(async (_, _) => {
			if (interactive && interactiveHandler is not null) {
				return await interactiveHandler(CancellationToken.None).ConfigureAwait(false);
			}

			app.ShowHelp();
			return ExitCodes.Ok;
		});

		return app;
	}

	private static Command BuildPlanCommand(CommandRunner runner) {
		string? preset = null;
		bool? includeHkMo = null;
		bool? includeLocalCa = null;
		bool? includeGlobalMalicious = null;
		CodeSigningMode? codeSigning = null;
		bool? includeExpired = null;
		TargetScope? scope = null;
		var targets = new List<string>();
		string? catalogPath = null;
		var format = "text";
		var forceBrowserPolicy = false;

		var cmd = new Command("plan", "Dry-run policy evaluation without modifying trust stores") {
			new HelpOption(),
			{ "preset=", "Policy preset (balanced|strict|ca-only)", v => preset = v },
			{ "include-hk-mo", "Include Hong Kong & Macao CAs", v => includeHkMo = v is not null },
			{ "include-local-ca", "Include local/enterprise CAs", v => includeLocalCa = v is not null },
			{ "no-global-malicious", "Exclude non-CN known malicious CAs (global_malicious)", v => { if (v is not null) { includeGlobalMalicious = false; } } },
			{ "code-signing=", "Windows code signing mode (none|intrusive|all)", v => codeSigning = ParseCodeSigning(v) },
			{ "include-expired", "Include expired medium/low TLS certificates", v => includeExpired = v is not null },
			{ "scope=", "Target scope (all|system|user)", v => scope = ParseScope(v) },
			{ "target=", "Restrict to specific adapter ID (repeatable)", v => { if (!string.IsNullOrWhiteSpace(v)) { targets.Add(v); } } },
			{ "catalog=", "Explicit catalog directory path", v => catalogPath = v },
			{ "format=", "Output format (text|json)", v => format = v ?? "text" },
			{ "force-browser-policy", "Force writing Windows/macOS Chromium enterprise policies (managed endpoints only)", v => forceBrowserPolicy = v is not null }
		};

		cmd.Add((_, _) => ValueTask.FromResult(runner.RunPlan(new PolicyCommandOptions {
			Preset = preset,
			IncludeHkMo = includeHkMo,
			IncludeLocalCa = includeLocalCa,
			IncludeGlobalMalicious = includeGlobalMalicious,
			CodeSigning = codeSigning,
			IncludeExpired = includeExpired,
			Scope = scope,
			Targets = targets,
			CatalogPath = catalogPath,
			Format = format,
			ForceBrowserPolicy = forceBrowserPolicy
		})));

		return cmd;
	}

	private static Command BuildApplyCommand(CommandRunner runner) {
		string? preset = null;
		bool? includeHkMo = null;
		bool? includeLocalCa = null;
		bool? includeGlobalMalicious = null;
		CodeSigningMode? codeSigning = null;
		bool? includeExpired = null;
		TargetScope? scope = null;
		var targets = new List<string>();
		string? catalogPath = null;
		var format = "text";
		var yes = false;
		var noSave = false;
		var forceBrowserPolicy = false;

		var cmd = new Command("apply", "Apply desired revocation policy to detected targets") {
			new HelpOption(),
			{ "preset=", "Policy preset (balanced|strict|ca-only)", v => preset = v },
			{ "include-hk-mo", "Include Hong Kong & Macao CAs", v => includeHkMo = v is not null },
			{ "include-local-ca", "Include local/enterprise CAs", v => includeLocalCa = v is not null },
			{ "no-global-malicious", "Exclude non-CN known malicious CAs (global_malicious)", v => { if (v is not null) { includeGlobalMalicious = false; } } },
			{ "code-signing=", "Windows code signing mode (none|intrusive|all)", v => codeSigning = ParseCodeSigning(v) },
			{ "include-expired", "Include expired medium/low TLS certificates", v => includeExpired = v is not null },
			{ "scope=", "Target scope (all|system|user)", v => scope = ParseScope(v) },
			{ "target=", "Restrict to specific adapter ID (repeatable)", v => { if (!string.IsNullOrWhiteSpace(v)) { targets.Add(v); } } },
			{ "catalog=", "Explicit catalog directory path", v => catalogPath = v },
			{ "format=", "Output format (text|json)", v => format = v ?? "text" },
			{ "y|yes", "Confirm non-interactive execution", v => yes = v is not null },
			{ "no-save", "Do not persist effective policy back to config.json", v => noSave = v is not null },
			{ "force-browser-policy", "Force writing Windows/macOS Chromium enterprise policies (managed endpoints only)", v => forceBrowserPolicy = v is not null }
		};

		cmd.Add((_, _) => ValueTask.FromResult(runner.RunApply(new ApplyCommandOptions {
			Preset = preset,
			IncludeHkMo = includeHkMo,
			IncludeLocalCa = includeLocalCa,
			IncludeGlobalMalicious = includeGlobalMalicious,
			CodeSigning = codeSigning,
			IncludeExpired = includeExpired,
			Scope = scope,
			Targets = targets,
			CatalogPath = catalogPath,
			Format = format,
			Yes = yes,
			NoSave = noSave,
			ForceBrowserPolicy = forceBrowserPolicy
		})));

		return cmd;
	}

	private static Command BuildSyncCommand(CommandRunner runner) {
		var quiet = false;
		var withDbUpdate = false;
		TargetScope? scope = null;
		string? catalogPath = null;
		string? proxy = null;

		var cmd = new Command("sync", "Reconcile trust stores offline from config.json") {
			new HelpOption(),
			{ "q|quiet", "Suppress routine output", v => quiet = v is not null },
			{ "with-db-update", "Check and download online catalog updates before syncing", v => withDbUpdate = v is not null },
			{ "scope=", "Target scope (all|system|user)", v => scope = ParseScope(v) },
			{ "catalog=", "Explicit catalog directory path", v => catalogPath = v },
			{ "proxy=", "Override HTTP/HTTPS proxy URL for --with-db-update", v => proxy = v }
		};

		cmd.Add(async (_, _) => await runner.RunSyncAsync(new SyncCommandOptions {
			Quiet = quiet,
			WithDbUpdate = withDbUpdate,
			Scope = scope,
			CatalogPath = catalogPath,
			Proxy = proxy
		}, CancellationToken.None).ConfigureAwait(false));

		return cmd;
	}

	private static Command BuildVerifyCommand(CommandRunner runner) {
		var format = "text";
		string? catalogPath = null;
		var targets = new List<string>();

		var cmd = new Command("verify", "Read-only audit of system and user trust stores") {
			new HelpOption(),
			{ "format=", "Output format (text|json)", v => format = v ?? "text" },
			{ "catalog=", "Explicit catalog directory path", v => catalogPath = v },
			{ "target=", "Restrict to specific adapter ID (repeatable)", v => { if (!string.IsNullOrWhiteSpace(v)) { targets.Add(v); } } }
		};

		cmd.Add((_, _) => ValueTask.FromResult(runner.RunVerify(new VerifyCommandOptions {
			Format = format,
			CatalogPath = catalogPath,
			Targets = targets
		})));

		return cmd;
	}

	private static Command BuildRestoreCommand(CommandRunner runner) {
		var rawBaseline = false;
		var force = false;
		TargetScope? scope = null;

		var cmd = new Command("restore", "One-click Baseline Restore via OwnedLedger and remove scheduled sync") {
			new HelpOption(),
			{ "raw-baseline", "Restore raw pre-first-touch baseline files instead of logical undo", v => rawBaseline = v is not null },
			{ "force", "Overwrite modified files during --raw-baseline restore", v => force = v is not null },
			{ "scope=", "Target scope (all|system|user)", v => scope = ParseScope(v) }
		};

		cmd.Add((_, _) => ValueTask.FromResult(runner.RunRestore(new RestoreCommandOptions {
			RawBaseline = rawBaseline,
			Force = force,
			Scope = scope
		})));

		return cmd;
	}

	private static Command BuildDbCommand(CommandRunner runner) {
		var dbCmd = new Command("db", "Manage external certificate catalog") { new HelpOption() };

		var allowDowngrade = false;
		TargetScope? updateScope = null;
		string? proxy = null;
		var updateCmd = new Command("update", "Download and verify signed catalog update") {
			new HelpOption(),
			{ "allow-downgrade", "Allow installing a catalog with a lower serial", v => allowDowngrade = v is not null },
			{ "scope=", "Target scope (all|system|user)", v => updateScope = ParseScope(v) },
			{ "proxy=", "Override HTTP/HTTPS proxy URL", v => proxy = v }
		};
		updateCmd.Add(async (_, _) => await runner.RunDbUpdateAsync(new DbUpdateCommandOptions {
			AllowDowngrade = allowDowngrade,
			Scope = updateScope,
			Proxy = proxy
		}, CancellationToken.None).ConfigureAwait(false));

		string? listCatalog = null;
		string? region = null;
		string? category = null;
		var listCmd = new Command("list", "List certificates in verified catalog") {
			new HelpOption(),
			{ "catalog=", "Explicit catalog directory path", v => listCatalog = v },
			{ "region=", "Filter by region (cn|hk_mo|global_malicious)", v => region = v },
			{ "category=", "Filter by category (root_ca|cross_signed_ca|intermediate_ca|local_ca|org_tls|code_signing)", v => category = v }
		};
		listCmd.Add((_, _) => {
			var opts = new DbListCommandOptions {
				CatalogPath = listCatalog,
				Region = region,
				Category = category
			};
			listCatalog = null;
			region = null;
			category = null;
			return ValueTask.FromResult(runner.RunDbList(opts));
		});

		string? checkCatalog = null;
		var checkCmd = new Command("check", "Verify local catalog integrity") {
			new HelpOption(),
			{ "catalog=", "Explicit catalog directory path", v => checkCatalog = v }
		};
		checkCmd.Add((_, _) => ValueTask.FromResult(runner.RunDbCheck(checkCatalog)));

		dbCmd.Add(updateCmd);
		dbCmd.Add(listCmd);
		dbCmd.Add(checkCmd);
		return dbCmd;
	}

	private static Command BuildAllowlistCommand(CommandRunner runner) {
		var allowCmd = new Command("allowlist", "Manage local certificate/organization allowlist exceptions") { new HelpOption() };

		TargetScope? listScope = null;
		var listFormat = "text";
		var listCmd = new Command("list", "List configured allowlist entries") {
			new HelpOption(),
			{ "scope=", "Target scope (all|system|user)", v => listScope = ParseScope(v) },
			{ "format=", "Output format (text|json)", v => listFormat = v ?? "text" }
		};
		listCmd.Add((_, _) => ValueTask.FromResult(runner.RunAllowlistList(new AllowlistCommandOptions {
			Scope = listScope,
			Format = listFormat
		})));

		var addShas = new List<string>();
		var addOrgs = new List<string>();
		TargetScope? addScope = null;
		var addCmd = new Command("add", "Add SHA-256 fingerprint(s) or organization name(s) to allowlist") {
			new HelpOption(),
			{ "sha256=", "Certificate DER SHA-256 hex fingerprint (repeatable)", v => { if (!string.IsNullOrWhiteSpace(v)) { addShas.Add(v); } } },
			{ "org=", "Organization name to exempt (repeatable)", v => { if (!string.IsNullOrWhiteSpace(v)) { addOrgs.Add(v); } } },
			{ "scope=", "Config scope to update (system|user)", v => addScope = ParseScope(v) }
		};
		addCmd.Add((_, _) => {
			var opts = new AllowlistCommandOptions {
				Sha256 = [.. addShas],
				Orgs = [.. addOrgs],
				Scope = addScope
			};
			addShas.Clear();
			addOrgs.Clear();
			addScope = null;
			return ValueTask.FromResult(runner.RunAllowlistAdd(opts));
		});

		var removeShas = new List<string>();
		var removeOrgs = new List<string>();
		TargetScope? removeScope = null;
		var removeCmd = new Command("remove", "Remove SHA-256 fingerprint(s) or organization name(s) from allowlist") {
			new HelpOption(),
			{ "sha256=", "Certificate DER SHA-256 hex fingerprint (repeatable)", v => { if (!string.IsNullOrWhiteSpace(v)) { removeShas.Add(v); } } },
			{ "org=", "Organization name to remove (repeatable)", v => { if (!string.IsNullOrWhiteSpace(v)) { removeOrgs.Add(v); } } },
			{ "scope=", "Config scope to update (system|user)", v => removeScope = ParseScope(v) }
		};
		removeCmd.Add((_, _) => {
			var opts = new AllowlistCommandOptions {
				Sha256 = [.. removeShas],
				Orgs = [.. removeOrgs],
				Scope = removeScope
			};
			removeShas.Clear();
			removeOrgs.Clear();
			removeScope = null;
			return ValueTask.FromResult(runner.RunAllowlistRemove(opts));
		});

		allowCmd.Add(listCmd);
		allowCmd.Add(addCmd);
		allowCmd.Add(removeCmd);
		return allowCmd;
	}

	private static Command BuildScheduleCommand(CommandRunner runner) {
		var schedCmd = new Command("schedule", "Manage lightweight native periodic sync") { new HelpOption() };

		foreach (var action in new[] { "install", "remove", "status" }) {
			TargetScope? scope = null;
			var sub = new Command(action, $"{action} periodic offline sync task") {
				new HelpOption(),
				{ "scope=", "Target scope (all|system|user)", v => scope = ParseScope(v) }
			};
			var capturedAction = action;
			sub.Add((_, _) => ValueTask.FromResult(runner.RunSchedule(capturedAction, scope)));
			schedCmd.Add(sub);
		}

		return schedCmd;
	}

	private static Command BuildExportCommand(CommandRunner runner) {
		var exportCmd = new Command("export", "Export declarative modules or clean CA bundles") { new HelpOption() };

		foreach (var kind in new[] { "nixos", "bundle" }) {
			string? output = null;
			string? preset = null;
			bool? includeHkMo = null;
			bool? includeLocalCa = null;
			string? catalogPath = null;
			TargetScope? scope = null;

			var sub = new Command(kind, kind == "nixos" ? "Export NixOS declarative module" : "Export filtered ca-bundle.pem") {
				new HelpOption(),
				{ "o|output=", "Output file path", v => output = v },
				{ "preset=", "Policy preset (balanced|strict|ca-only)", v => preset = v },
				{ "include-hk-mo", "Include Hong Kong & Macao CAs", v => includeHkMo = v is not null },
				{ "include-local-ca", "Include local/enterprise CAs", v => includeLocalCa = v is not null },
				{ "scope=", "Target scope (all|system|user)", v => scope = ParseScope(v) },
				{ "catalog=", "Explicit catalog directory path", v => catalogPath = v }
			};

			var capturedKind = kind;
			sub.Add((_, _) => {
				var opts = new ExportCommandOptions {
					OutputPath = output,
					Preset = preset,
					IncludeHkMo = includeHkMo,
					IncludeLocalCa = includeLocalCa,
					Scope = scope,
					CatalogPath = catalogPath
				};
				return ValueTask.FromResult(capturedKind == "nixos"
					? runner.RunExportNixos(opts)
					: runner.RunExportBundle(opts));
			});
			exportCmd.Add(sub);
		}

		return exportCmd;
	}

	private static TargetScope ParseScope(string? value) =>
		(value ?? "").ToUpperInvariant() switch {
			"ALL" => TargetScope.All,
			"SYSTEM" => TargetScope.System,
			"USER" => TargetScope.User,
			_ => throw new CommandOptionException($"Invalid scope '{value}'. Expected all|system|user.", "scope")
		};

	private static CodeSigningMode ParseCodeSigning(string? value) =>
		(value ?? "").ToUpperInvariant() switch {
			"NONE" => CodeSigningMode.None,
			"INTRUSIVE" => CodeSigningMode.Intrusive,
			"ALL" => CodeSigningMode.All,
			_ => throw new CommandOptionException($"Invalid code-signing mode '{value}'. Expected none|intrusive|all.", "code-signing")
		};

	private static string ResolveVersion() {
		var assembly = typeof(CommandLineFactory).Assembly;
		var info = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
		if (!string.IsNullOrWhiteSpace(info)) {
			var plusIdx = info.IndexOf('+', StringComparison.Ordinal);
			return plusIdx > 0 ? info[..plusIdx] : info;
		}

		return assembly.GetName().Version?.ToString(3) ?? "0.0.0";
	}
}