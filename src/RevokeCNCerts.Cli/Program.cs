using RevokeCNCerts.Cli.Commands;
using RevokeCNCerts.Cli.Composition;

var services = AppCompositionRoot.CreateDefault();
var runner = new CommandRunner(services, Console.Out, Console.Error);
var app = CommandLineFactory.Create(runner);
return await app.RunAsync(args).ConfigureAwait(false);