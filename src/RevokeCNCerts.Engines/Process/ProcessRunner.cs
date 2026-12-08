using System.Diagnostics;

namespace RevokeCNCerts.Engines.Process;

public sealed class ProcessRunner : IProcessRunner {
	public static readonly ProcessRunner Instance = new();

	public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) {
		var psi = new ProcessStartInfo {
			FileName = fileName,
			UseShellExecute = false,
			RedirectStandardOutput = true,
			RedirectStandardError = true,
			CreateNoWindow = true
		};

		if (!string.IsNullOrEmpty(workingDir)) {
			psi.WorkingDirectory = workingDir;
		}

		foreach (var arg in args) {
			psi.ArgumentList.Add(arg);
		}

		using var proc = System.Diagnostics.Process.Start(psi)
			?? throw new InvalidOperationException($"Failed to start process '{fileName}'.");

		var stdOutTask = proc.StandardOutput.ReadToEndAsync();
		var stdErrTask = proc.StandardError.ReadToEndAsync();
		proc.WaitForExit();
		Task.WaitAll(stdOutTask, stdErrTask);

		return new ProcessResult(proc.ExitCode, stdOutTask.Result, stdErrTask.Result);
	}
}