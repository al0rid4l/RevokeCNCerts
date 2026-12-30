using RevokeCNCerts.Cli.Commands;
using RevokeCNCerts.Core.Models;

using XenoAtom.Terminal;
using XenoAtom.Terminal.UI;
using XenoAtom.Terminal.UI.Controls;

namespace RevokeCNCerts.Cli.Ui;

internal sealed record WizardOptions {
	public string? CatalogPath { get; init; }
	public TargetScope? Scope { get; init; }
}

internal sealed class WizardSelectionModel {
	public string Preset { get; set; } = "balanced";
	public bool IncludeHkMo { get; set; }
	public bool IncludeLocalCa { get; set; }
	public bool IncludeGlobalMalicious { get; set; } = true;
	public CodeSigningMode CodeSigning { get; set; } = CodeSigningMode.Intrusive;
	public bool IncludeExpired { get; set; }

	public static WizardSelectionModel ForPreset(string preset) =>
		preset.ToLowerInvariant() switch {
			"strict" => new WizardSelectionModel {
				Preset = "strict",
				IncludeHkMo = true,
				IncludeLocalCa = true,
				IncludeGlobalMalicious = true,
				CodeSigning = CodeSigningMode.All,
				IncludeExpired = false
			},
			"ca-only" => new WizardSelectionModel {
				Preset = "ca-only",
				IncludeHkMo = false,
				IncludeLocalCa = false,
				IncludeGlobalMalicious = true,
				CodeSigning = CodeSigningMode.None,
				IncludeExpired = false
			},
			_ => new WizardSelectionModel {
				Preset = "balanced",
				IncludeHkMo = false,
				IncludeLocalCa = false,
				IncludeGlobalMalicious = true,
				CodeSigning = CodeSigningMode.Intrusive,
				IncludeExpired = false
			}
		};

	public DesiredPolicy ToDesiredPolicy() {
		var defaults = ForPreset(Preset);
		return new DesiredPolicy(
			Preset: Preset,
			IncludeHkMo: IncludeHkMo == defaults.IncludeHkMo ? null : IncludeHkMo,
			IncludeLocalCa: IncludeLocalCa == defaults.IncludeLocalCa ? null : IncludeLocalCa,
			IncludeGlobalMalicious: IncludeGlobalMalicious == defaults.IncludeGlobalMalicious ? null : IncludeGlobalMalicious,
			CodeSigning: CodeSigning == defaults.CodeSigning ? null : CodeSigning,
			IncludeExpired: IncludeExpired == defaults.IncludeExpired ? null : IncludeExpired);
	}
}

internal sealed record WizardContext(
	string PlatformKey,
	bool IsElevated,
	TargetScope EffectiveScope,
	bool IsNixOs,
	string? CatalogPath = null,
	IReadOnlyList<string>? DetectedTargets = null,
	IReadOnlyList<string>? Warnings = null);

internal sealed record WizardPromptResult(
	bool Confirmed,
	bool InstallSchedule,
	WizardSelectionModel Selection);

internal sealed class InteractiveWizard(CommandRunner runner) {
	private static readonly string[] PresetChoices = ["balanced", "strict", "ca-only"];
	private static readonly string[] CodeSigningChoices = ["none", "intrusive", "all"];

	public Task<int> RunAsync(WizardOptions options, CancellationToken ct) {
		ct.ThrowIfCancellationRequested();
		var exitCode = RunWithPrompt(options, RunTerminalUiPrompt);
		return Task.FromResult(exitCode);
	}

	public int RunWithPrompt(WizardOptions options, Func<WizardContext, WizardPromptResult> promptHandler) {
		var isElevated = runner.Services.PrivilegeChecker.IsElevated();
		var effectiveScope = options.Scope ?? (isElevated ? TargetScope.All : TargetScope.User);
		var isNixOs = string.Equals(runner.Services.PlatformKey, "linux", StringComparison.OrdinalIgnoreCase)
			&& File.Exists("/etc/NIXOS");

		var envSnapshot = runner.Services.Orchestrator.InspectEnvironment(effectiveScope);
		var detectedNames = envSnapshot.DetectedTargets
			.Select(static t => $"{t.DisplayName} [{t.AdapterId}]")
			.ToList();

		var context = new WizardContext(
			runner.Services.PlatformKey,
			isElevated,
			effectiveScope,
			isNixOs,
			options.CatalogPath,
			detectedNames,
			envSnapshot.Warnings);
		var promptResult = promptHandler(context);
		if (!promptResult.Confirmed) {
			return ExitCodes.Ok;
		}

		var policy = promptResult.Selection.ToDesiredPolicy();
		var applyExit = runner.RunApply(new ApplyCommandOptions {
			Preset = policy.Preset,
			IncludeHkMo = policy.IncludeHkMo,
			IncludeLocalCa = policy.IncludeLocalCa,
			IncludeGlobalMalicious = policy.IncludeGlobalMalicious,
			CodeSigning = policy.CodeSigning,
			IncludeExpired = policy.IncludeExpired,
			Scope = effectiveScope,
			CatalogPath = options.CatalogPath,
			Yes = true,
			NoSave = false
		});

		if (applyExit != ExitCodes.Ok) {
			return applyExit;
		}

		if (promptResult.InstallSchedule && !isNixOs) {
			return runner.RunSchedule("install", effectiveScope);
		}

		return ExitCodes.Ok;
	}

	private WizardPromptResult RunTerminalUiPrompt(WizardContext context) {
		var presetSelect = new Select<string>(PresetChoices, selectedIndex: 0);
		var hkMoCheck = new CheckBox("Include Hong Kong & Macao CAs (hk_mo)", isChecked: false);
		var localCaCheck = new CheckBox("Include local / enterprise / bank CAs (local_ca)", isChecked: false);
		var globalMaliciousCheck = new CheckBox("Include known malicious global CAs (global_malicious)", isChecked: true);
		var expiredCheck = new CheckBox("Include expired medium/low TLS certificates", isChecked: false);
		var codeSigningSelect = new Select<string>(CodeSigningChoices, selectedIndex: 1);
		var scheduleCheck = new CheckBox("Install lightweight weekly offline sync schedule", isChecked: false);
		var planPreview = new TextBlock("Press 'Preview Plan' to inspect target changes before applying.");

		var done = false;
		var confirmed = false;
		var lastPresetIdx = presetSelect.SelectedIndex;

		var previewBtn = new Button(new TextBlock("Preview Plan"));
		previewBtn.ClickRouted += (_, _) => {
			var policy = ReadSelection(presetSelect, hkMoCheck, localCaCheck, globalMaliciousCheck, expiredCheck, codeSigningSelect).ToDesiredPolicy();
			var sw = new StringWriter();
			var err = new StringWriter();
			var previewRunner = new CommandRunner(runner.Services, sw, err);
			_ = previewRunner.RunPlan(new PolicyCommandOptions {
				Preset = policy.Preset,
				IncludeHkMo = policy.IncludeHkMo,
				IncludeLocalCa = policy.IncludeLocalCa,
				IncludeGlobalMalicious = policy.IncludeGlobalMalicious,
				CodeSigning = policy.CodeSigning,
				IncludeExpired = policy.IncludeExpired,
				Scope = context.EffectiveScope,
				CatalogPath = context.CatalogPath
			});
			var output = sw.ToString();
			var error = err.ToString();
			planPreview.Text = string.IsNullOrWhiteSpace(error) ? output.Trim() : error.Trim();
		};

		var applyBtn = new Button(new TextBlock("Confirm & Apply"));
		applyBtn.ClickRouted += (_, _) => {
			confirmed = true;
			done = true;
		};

		var cancelBtn = new Button(new TextBlock("Cancel"));
		cancelBtn.ClickRouted += (_, _) => {
			confirmed = false;
			done = true;
		};

		var detectedList = context.DetectedTargets is { Count: > 0 } targets
			? string.Join("\n", targets.Select(static t => "  - " + t))
			: "  (No supported targets detected for current scope)";

		var envLines = new List<Visual> {
			new TextBlock($"Environment: platform={context.PlatformKey}, elevated={context.IsElevated}, scope={context.EffectiveScope}"),
			new TextBlock("Detected targets:\n" + detectedList)
		};

		if (context.Warnings is { Count: > 0 } warnings) {
			envLines.Add(new TextBlock("Warnings (action needed / unsupported profiles):\n"
				+ string.Join("\n", warnings.Select(static w => "  ! " + w))));
		}

		var policyRows = new List<Visual> {
			new TextBlock("Preset (balanced / strict / ca-only):"),
			presetSelect,
			hkMoCheck,
			localCaCheck,
			globalMaliciousCheck,
			expiredCheck
		};

		if (string.Equals(context.PlatformKey, "windows", StringComparison.OrdinalIgnoreCase)) {
			policyRows.Add(new TextBlock("Windows Authenticode Code Signing (none / intrusive / all):"));
			policyRows.Add(codeSigningSelect);
		}

		if (!context.IsNixOs) {
			policyRows.Add(scheduleCheck);
		}

		var root = new VStack(
			new Group(new TextBlock("Detected Environment"), new VStack([.. envLines])),
			new Group(new TextBlock("RevokeCNCerts Policy Options"), new VStack([.. policyRows])),
			new Group(new TextBlock("Dry-Run Preview"), planPreview),
			new HStack(previewBtn, applyBtn, cancelBtn));

		Terminal.Run(root, () => {
			if (presetSelect.SelectedIndex != lastPresetIdx) {
				lastPresetIdx = presetSelect.SelectedIndex;
				var defaults = WizardSelectionModel.ForPreset(PresetChoices[Math.Clamp(lastPresetIdx, 0, PresetChoices.Length - 1)]);
				hkMoCheck.IsChecked = defaults.IncludeHkMo;
				localCaCheck.IsChecked = defaults.IncludeLocalCa;
				globalMaliciousCheck.IsChecked = defaults.IncludeGlobalMalicious;
				codeSigningSelect.SelectedIndex = defaults.CodeSigning switch {
					CodeSigningMode.None => 0,
					CodeSigningMode.All => 2,
					_ => 1
				};
			}

			return done ? TerminalLoopResult.Stop : TerminalLoopResult.Continue;
		});

		var finalSelection = ReadSelection(presetSelect, hkMoCheck, localCaCheck, globalMaliciousCheck, expiredCheck, codeSigningSelect);
		return new WizardPromptResult(confirmed, scheduleCheck.IsChecked, finalSelection);
	}

	private static WizardSelectionModel ReadSelection(
		Select<string> presetSelect,
		CheckBox hkMoCheck,
		CheckBox localCaCheck,
		CheckBox globalMaliciousCheck,
		CheckBox expiredCheck,
		Select<string> codeSigningSelect) {
		var presetIdx = Math.Clamp(presetSelect.SelectedIndex, 0, PresetChoices.Length - 1);
		var csIdx = Math.Clamp(codeSigningSelect.SelectedIndex, 0, CodeSigningChoices.Length - 1);
		var csMode = csIdx switch {
			0 => CodeSigningMode.None,
			2 => CodeSigningMode.All,
			_ => CodeSigningMode.Intrusive
		};

		return new WizardSelectionModel {
			Preset = PresetChoices[presetIdx],
			IncludeHkMo = hkMoCheck.IsChecked,
			IncludeLocalCa = localCaCheck.IsChecked,
			IncludeGlobalMalicious = globalMaliciousCheck.IsChecked,
			IncludeExpired = expiredCheck.IsChecked,
			CodeSigning = csMode
		};
	}
}