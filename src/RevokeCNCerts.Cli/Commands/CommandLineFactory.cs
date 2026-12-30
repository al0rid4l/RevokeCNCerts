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
				interactive = false;
				return await interactiveHandler(CancellationToken.None).ConfigureAwait(false);
			}

			app.ShowHelp();
			return ExitCodes.Ok;
		});

		return app;
	}

	private static Command BuildPlanCommand(CommandRunner runner) {
		var state = new PolicyOptionState();
		var cmd = new Command("plan", "Dry-run policy evaluation without modifying trust stores") { new HelpOption() };
		state.RegisterOn(cmd);

		cmd.Add((_, _) => ValueTask.FromResult(runner.RunPlan(state.SnapshotPolicyAndReset())));
		return cmd;
	}

	private static Command BuildApplyCommand(CommandRunner runner) {
		var state = new PolicyOptionState();
		var yes = false;
		var noSave = false;

		var cmd = new Command("apply", "Apply desired revocation policy to detected targets") { new HelpOption() };
		state.RegisterOn(cmd);
		cmd.Add("y|yes", "Confirm non-interactive execution", v => yes = v is not null);
		cmd.Add("no-save", "Do not persist effective policy back to config.json", v => noSave = v is not null);

		cmd.Add((_, _) => {
			var opts = state.SnapshotApplyAndReset(yes, noSave);
			yes = false;
			noSave = false;
			return ValueTask.FromResult(runner.RunApply(opts));
		});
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

		cmd.Add(async (_, _) => {
			var opts = new SyncCommandOptions {
				Quiet = quiet,
				WithDbUpdate = withDbUpdate,
				Scope = scope,
				CatalogPath = catalogPath,
				Proxy = proxy
			};
			quiet = false;
			withDbUpdate = false;
			scope = null;
			catalogPath = null;
			proxy = null;
			return await runner.RunSyncAsync(opts, CancellationToken.None).ConfigureAwait(false);
		});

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

		cmd.Add((_, _) => {
			var opts = new VerifyCommandOptions {
				Format = format,
				CatalogPath = catalogPath,
				Targets = [.. targets]
			};
			format = "text";
			catalogPath = null;
			targets.Clear();
			return ValueTask.FromResult(runner.RunVerify(opts));
		});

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

		cmd.Add((_, _) => {
			var opts = new RestoreCommandOptions {
				RawBaseline = rawBaseline,
				Force = force,
				Scope = scope
			};
			rawBaseline = false;
			force = false;
			scope = null;
			return ValueTask.FromResult(runner.RunRestore(opts));
		});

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
		updateCmd.Add(async (_, _) => {
			var opts = new DbUpdateCommandOptions {
				AllowDowngrade = allowDowngrade,
				Scope = updateScope,
				Proxy = proxy
			};
			allowDowngrade = false;
			updateScope = null;
			proxy = null;
			return await runner.RunDbUpdateAsync(opts, CancellationToken.None).ConfigureAwait(false);
		});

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
		checkCmd.Add((_, _) => {
			var path = checkCatalog;
			checkCatalog = null;
			return ValueTask.FromResult(runner.RunDbCheck(path));
		});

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
			{ "scope=", "Scope to inspect (all|system|user)", v => listScope = ParseScope(v) },
			{ "format=", "Output format (text|json)", v => listFormat = v ?? "text" }
		};
		listCmd.Add((_, _) => {
			var opts = new AllowlistCommandOptions {
				Scope = listScope,
				Format = listFormat
			};
			listScope = null;
			listFormat = "text";
			return ValueTask.FromResult(runner.RunAllowlistList(opts));
		});

		allowCmd.Add(listCmd);
		allowCmd.Add(BuildAllowlistMutationCommand(
			"add",
			"Add SHA-256 fingerprint(s) or organization name(s) to allowlist",
			"Organization name to exempt (repeatable)",
			runner.RunAllowlistAdd));
		allowCmd.Add(BuildAllowlistMutationCommand(
			"remove",
			"Remove SHA-256 fingerprint(s) or organization name(s) from allowlist",
			"Organization name to remove (repeatable)",
			runner.RunAllowlistRemove));
		return allowCmd;
	}

	private static Command BuildAllowlistMutationCommand(
		string name,
		string description,
		string orgOptionDescription,
		Func<AllowlistCommandOptions, int> handler) {
		var shas = new List<string>();
		var orgs = new List<string>();
		TargetScope? scope = null;
		var cmd = new Command(name, description) {
			new HelpOption(),
			{ "sha256=", "Certificate DER SHA-256 hex fingerprint (repeatable)", v => { if (!string.IsNullOrWhiteSpace(v)) { shas.Add(v); } } },
			{ "org=", orgOptionDescription, v => { if (!string.IsNullOrWhiteSpace(v)) { orgs.Add(v); } } },
			{ "scope=", "Config scope to update (system|user)", v => scope = ParseScope(v) }
		};
		cmd.Add((_, _) => {
			var opts = new AllowlistCommandOptions {
				Sha256 = [.. shas],
				Orgs = [.. orgs],
				Scope = scope
			};
			shas.Clear();
			orgs.Clear();
			scope = null;
			return ValueTask.FromResult(handler(opts));
		});
		return cmd;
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
			sub.Add((_, _) => {
				var effectiveScope = scope;
				scope = null;
				return ValueTask.FromResult(runner.RunSchedule(capturedAction, effectiveScope));
			});
			schedCmd.Add(sub);
		}

		return schedCmd;
	}

	private static Command BuildExportCommand(CommandRunner runner) {
		var exportCmd = new Command("export", "Export declarative modules or clean CA bundles") { new HelpOption() };

		foreach (var kind in new[] { "nixos", "bundle" }) {
			var state = new PolicyOptionState();
			string? output = null;

			var sub = new Command(kind, kind == "nixos" ? "Export NixOS declarative module" : "Export filtered ca-bundle.pem") {
				new HelpOption(),
				{ "o|output=", "Output file path", v => output = v }
			};
			state.RegisterPolicyFiltersOn(sub);

			var capturedKind = kind;
			sub.Add((_, _) => {
				var opts = state.SnapshotExportAndReset(output);
				output = null;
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

	private sealed class PolicyOptionState {
		private string? _preset;
		private bool? _includeHkMo;
		private bool? _includeLocalCa;
		private bool? _includeGlobalMalicious;
		private CodeSigningMode? _codeSigning;
		private bool? _includeExpired;
		private TargetScope? _scope;
		private readonly List<string> _targets = [];
		private string? _catalogPath;
		private string _format = "text";
		private bool? _forceBrowserPolicy;

		public void RegisterPolicyFiltersOn(Command cmd) {
			cmd.Add("preset=", "Policy preset (balanced|strict|ca-only); resets prior config overrides", v => _preset = v);
			cmd.Add("include-hk-mo", "Include Hong Kong & Macao CAs", v => { if (v is not null) { _includeHkMo = true; } });
			cmd.Add("no-hk-mo", "Exclude Hong Kong & Macao CAs", v => { if (v is not null) { _includeHkMo = false; } });
			cmd.Add("include-local-ca", "Include local/enterprise CAs", v => { if (v is not null) { _includeLocalCa = true; } });
			cmd.Add("no-local-ca", "Exclude local/enterprise CAs", v => { if (v is not null) { _includeLocalCa = false; } });
			cmd.Add("include-global-malicious", "Include non-CN known malicious CAs (global_malicious)", v => { if (v is not null) { _includeGlobalMalicious = true; } });
			cmd.Add("no-global-malicious", "Exclude non-CN known malicious CAs (global_malicious)", v => { if (v is not null) { _includeGlobalMalicious = false; } });
			cmd.Add("code-signing=", "Windows code signing mode (none|intrusive|all)", v => _codeSigning = ParseCodeSigning(v));
			cmd.Add("include-expired", "Include expired medium/low TLS certificates", v => { if (v is not null) { _includeExpired = true; } });
			cmd.Add("no-expired", "Exclude expired medium/low TLS certificates", v => { if (v is not null) { _includeExpired = false; } });
			cmd.Add("scope=", "Target scope (all|system|user)", v => _scope = ParseScope(v));
			cmd.Add("catalog=", "Explicit catalog directory path", v => _catalogPath = v);
		}

		public void RegisterOn(Command cmd) {
			RegisterPolicyFiltersOn(cmd);
			cmd.Add("target=", "Restrict to specific adapter ID (repeatable)", v => { if (!string.IsNullOrWhiteSpace(v)) { _targets.Add(v); } });
			cmd.Add("format=", "Output format (text|json)", v => _format = v ?? "text");
			cmd.Add("force-browser-policy", "Force writing Windows/macOS Chromium enterprise policies (managed endpoints only)", v => { if (v is not null) { _forceBrowserPolicy = true; } });
			cmd.Add("no-force-browser-policy", "Disable forced Windows/macOS Chromium enterprise policies", v => { if (v is not null) { _forceBrowserPolicy = false; } });
		}

		public PolicyCommandOptions SnapshotPolicyAndReset() {
			var opts = new PolicyCommandOptions {
				Preset = _preset,
				IncludeHkMo = _includeHkMo,
				IncludeLocalCa = _includeLocalCa,
				IncludeGlobalMalicious = _includeGlobalMalicious,
				CodeSigning = _codeSigning,
				IncludeExpired = _includeExpired,
				Scope = _scope,
				Targets = [.. _targets],
				CatalogPath = _catalogPath,
				Format = _format,
				ForceBrowserPolicy = _forceBrowserPolicy
			};
			Reset();
			return opts;
		}

		public ApplyCommandOptions SnapshotApplyAndReset(bool yes, bool noSave) {
			var opts = new ApplyCommandOptions {
				Preset = _preset,
				IncludeHkMo = _includeHkMo,
				IncludeLocalCa = _includeLocalCa,
				IncludeGlobalMalicious = _includeGlobalMalicious,
				CodeSigning = _codeSigning,
				IncludeExpired = _includeExpired,
				Scope = _scope,
				Targets = [.. _targets],
				CatalogPath = _catalogPath,
				Format = _format,
				ForceBrowserPolicy = _forceBrowserPolicy,
				Yes = yes,
				NoSave = noSave
			};
			Reset();
			return opts;
		}

		public ExportCommandOptions SnapshotExportAndReset(string? outputPath) {
			var opts = new ExportCommandOptions {
				OutputPath = outputPath,
				Preset = _preset,
				IncludeHkMo = _includeHkMo,
				IncludeLocalCa = _includeLocalCa,
				IncludeGlobalMalicious = _includeGlobalMalicious,
				CodeSigning = _codeSigning,
				IncludeExpired = _includeExpired,
				Scope = _scope,
				CatalogPath = _catalogPath
			};
			Reset();
			return opts;
		}

		private void Reset() {
			_preset = null;
			_includeHkMo = null;
			_includeLocalCa = null;
			_includeGlobalMalicious = null;
			_codeSigning = null;
			_includeExpired = null;
			_scope = null;
			_targets.Clear();
			_catalogPath = null;
			_format = "text";
			_forceBrowserPolicy = null;
		}
	}
}
