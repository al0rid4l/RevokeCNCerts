using RevokeCNCerts.Core.Models;

namespace RevokeCNCerts.Engines.EnvVars;

public interface IEnvironmentStore {
	string? GetValue(string name, TargetScope scope);
	void SetValue(string name, string value, TargetScope scope);
	void RemoveValue(string name, TargetScope scope);
}
