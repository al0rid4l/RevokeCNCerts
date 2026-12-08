using RevokeCNCerts.Cli.Commands;
using RevokeCNCerts.Cli.Composition;
using RevokeCNCerts.Cli.Ui;

var services = AppCompositionRoot.CreateDefault();
var runner = new CommandRunner(services, Console.Out, Console.Error);
var wizard = new InteractiveWizard(runner);

if (args.Length == 0 && !Console.IsInputRedirected && !Console.IsOutputRedirected) {
	return await wizard.RunAsync(new WizardOptions(), CancellationToken.None).ConfigureAwait(false);
}

var app = CommandLineFactory.Create(
	runner,
	interactiveHandler: ct => wizard.RunAsync(new WizardOptions(), ct));
return await app.RunAsync(args).ConfigureAwait(false);