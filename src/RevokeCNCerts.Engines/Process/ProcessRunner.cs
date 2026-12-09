using System.Diagnostics;

namespace RevokeCNCerts.Engines.Process;

public sealed class ProcessRunner : IProcessRunner {
	public static readonly ProcessRunner Instance = new();

	public ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null) {
		var psi = new ProcessStartInfo(fileName, args) {
			RedirectStandardOutput = true,
			RedirectStandardError = true,
			CreateNoWindow = true,
			InheritedHandles = []
		};

		if (!string.IsNullOrEmpty(workingDir)) {
			psi.WorkingDirectory = workingDir;
		}

		var output = System.Diagnostics.Process.RunAndCaptureText(psi);
		return new ProcessResult(output.ExitStatus.ExitCode, output.StandardOutput, output.StandardError);
	}
}
