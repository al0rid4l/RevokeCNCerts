using RevokeCNCerts.Core.Models;

namespace RevokeCNCerts.Engines.EnvVars;

public sealed class EnvVarEngine(IEnvironmentStore store) {
	public string? GetEffectiveValue(string name, TargetScope scope = TargetScope.All) {
		if (scope == TargetScope.User) {
			return store.GetValue(name, TargetScope.User);
		}

		if (scope == TargetScope.System) {
			return store.GetValue(name, TargetScope.System);
		}

		var userVal = store.GetValue(name, TargetScope.User);
		if (!string.IsNullOrEmpty(userVal)) {
			return userVal;
		}

		return store.GetValue(name, TargetScope.System);
	}

	public string? GetScopeValue(string name, TargetScope scope) =>
		store.GetValue(name, scope);

	public void SetManagedVar(string name, string value, TargetScope scope) =>
		store.SetValue(name, value, NormalizeWriteScope(scope));

	public void RemoveManagedVarIfMatching(string name, string expectedValue, TargetScope scope) {
		var writeScope = NormalizeWriteScope(scope);
		var current = store.GetValue(name, writeScope);
		if (current is not null && string.Equals(current.Trim(), expectedValue.Trim(), StringComparison.Ordinal)) {
			store.RemoveValue(name, writeScope);
		}
	}

	public void RemoveManagedVar(string name, TargetScope scope) =>
		store.RemoveValue(name, NormalizeWriteScope(scope));

	public bool EnsureTokenInVar(string name, string token, TargetScope scope) {
		var writeScope = NormalizeWriteScope(scope);
		var current = store.GetValue(name, writeScope);
		if (ContainsToken(current, token)) {
			return false;
		}

		var updated = string.IsNullOrWhiteSpace(current)
			? token
			: string.Concat(current.Trim(), " ", token);
		store.SetValue(name, updated, writeScope);
		return true;
	}

	public bool RemoveTokenFromVar(string name, string token, TargetScope scope) {
		var writeScope = NormalizeWriteScope(scope);
		var current = store.GetValue(name, writeScope);
		if (!ContainsToken(current, token) || current is null) {
			return false;
		}

		var remaining = current
			.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries)
			.Where(t => !string.Equals(t, token, StringComparison.Ordinal))
			.ToList();

		if (remaining.Count == 0) {
			store.RemoveValue(name, writeScope);
		}
		else {
			store.SetValue(name, string.Join(' ', remaining), writeScope);
		}

		return true;
	}

	public static bool ContainsToken(string? value, string token) {
		if (string.IsNullOrWhiteSpace(value)) {
			return false;
		}

		foreach (var part in value.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries)) {
			if (string.Equals(part, token, StringComparison.Ordinal)) {
				return true;
			}
		}

		return false;
	}

	private static TargetScope NormalizeWriteScope(TargetScope scope) =>
		scope == TargetScope.User ? TargetScope.User : TargetScope.System;
}
