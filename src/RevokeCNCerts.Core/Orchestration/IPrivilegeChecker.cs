namespace RevokeCNCerts.Core.Orchestration;

public sealed class ElevationRequiredException : Exception {
	public ElevationRequiredException() { }

	public ElevationRequiredException(string message) : base(message) { }

	public ElevationRequiredException(string message, Exception innerException) : base(message, innerException) { }
}

public interface IPrivilegeChecker {
	bool IsElevated();
}

public sealed class DefaultPrivilegeChecker : IPrivilegeChecker {
	public static readonly DefaultPrivilegeChecker Instance = new();

	public bool IsElevated() => Environment.IsPrivilegedProcess;
}