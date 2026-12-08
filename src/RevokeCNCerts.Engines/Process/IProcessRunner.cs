namespace RevokeCNCerts.Engines.Process;

public sealed record ProcessResult(int ExitCode, string StdOut, string StdErr);

public interface IProcessRunner {
	ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null);
}