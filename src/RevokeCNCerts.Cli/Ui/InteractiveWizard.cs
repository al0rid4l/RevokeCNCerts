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
	public CodeSigningMode CodeSigning { get; set; } = CodeSigningMode.Intrusive;
	public bool IncludeExpired { get; set; }

	public static WizardSelectionModel ForPreset(string preset) =>
		preset.ToLowerInvariant() switch {
			"strict" => new WizardSelectionModel {
				Preset = "strict",
				IncludeHkMo = true,
				IncludeLocalCa = true,
				CodeSigning = CodeSigningMode.All,
				IncludeExpired = false
			},
			"ca-only" => new WizardSelectionModel {
				Preset = "ca-only",
				IncludeHkMo = false,
				IncludeLocalCa = false,
				CodeSigning = CodeSigningMode.None,
				IncludeExpired = false
			},
			_ => new WizardSelectionModel {
				Preset = "balanced",
				IncludeHkMo = false,
				IncludeLocalCa = false,
				CodeSigning = CodeSigningMode.Intrusive,
				IncludeExpired = false
			}
		};

	public DesiredPolicy ToDesiredPolicy() =>
		new(
			Preset: Preset,
			IncludeHkMo: IncludeHkMo,
			IncludeLocalCa: IncludeLocalCa,
			IncludeGlobalMalicious: true,
			CodeSigning: CodeSigning,
			IncludeExpired: IncludeExpired);
}

internal sealed record WizardContext(
	string PlatformKey,
	bool IsElevated,
	TargetScope EffectiveScope,
	bool IsNixOs,
	string? CatalogPath = null);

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

		var context = new WizardContext(runner.Services.PlatformKey, isElevated, effectiveScope, isNixOs, options.CatalogPath);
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
		var expiredCheck = new CheckBox("Include expired medium/low TLS certificates", isChecked: false);
		var codeSigningSelect = new Select<string>(CodeSigningChoices, selectedIndex: 1);
		var scheduleCheck = new CheckBox("Install lightweight weekly offline sync schedule", isChecked: false);
		var planPreview = new TextBlock("Press 'Preview Plan' to inspect target changes before applying.");

		var done = false;
		var confirmed = false;
		var lastPresetIdx = presetSelect.SelectedIndex;

		var previewBtn = new Button(new TextBlock("Preview Plan"));
		previewBtn.ClickRouted += (_, _) => {
			var sel = ReadSelection(presetSelect, hkMoCheck, localCaCheck, expiredCheck, codeSigningSelect);
			var sw = new StringWriter();
			var err = new StringWriter();
			var previewRunner = new CommandRunner(runner.Services, sw, err);
			_ = previewRunner.RunPlan(new PolicyCommandOptions {
				Preset = sel.Preset,
				IncludeHkMo = sel.IncludeHkMo,
				IncludeLocalCa = sel.IncludeLocalCa,
				CodeSigning = sel.CodeSigning,
				IncludeExpired = sel.IncludeExpired,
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

		var policyRows = new List<Visual> {
			new TextBlock($"Environment: platform={context.PlatformKey}, elevated={context.IsElevated}, scope={context.EffectiveScope}"),
			new TextBlock("Preset (balanced / strict / ca-only):"),
			presetSelect,
			hkMoCheck,
			localCaCheck,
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
			new Group(new TextBlock("RevokeCNCerts Interactive Setup"), new VStack([.. policyRows])),
			new Group(new TextBlock("Dry-Run Preview"), planPreview),
			new HStack(previewBtn, applyBtn, cancelBtn));

		Terminal.Run(root, () => {
			if (presetSelect.SelectedIndex != lastPresetIdx) {
				lastPresetIdx = presetSelect.SelectedIndex;
				var defaults = WizardSelectionModel.ForPreset(PresetChoices[Math.Clamp(lastPresetIdx, 0, PresetChoices.Length - 1)]);
				hkMoCheck.IsChecked = defaults.IncludeHkMo;
				localCaCheck.IsChecked = defaults.IncludeLocalCa;
				codeSigningSelect.SelectedIndex = defaults.CodeSigning switch {
					CodeSigningMode.None => 0,
					CodeSigningMode.All => 2,
					_ => 1
				};
			}

			return done ? TerminalLoopResult.Stop : TerminalLoopResult.Continue;
		});

		var finalSelection = ReadSelection(presetSelect, hkMoCheck, localCaCheck, expiredCheck, codeSigningSelect);
		return new WizardPromptResult(confirmed, scheduleCheck.IsChecked, finalSelection);
	}

	private static WizardSelectionModel ReadSelection(
		Select<string> presetSelect,
		CheckBox hkMoCheck,
		CheckBox localCaCheck,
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
			IncludeExpired = expiredCheck.IsChecked,
			CodeSigning = csMode
		};
	}
}