using RevokeCNCerts.Core.Catalog;

namespace RevokeCNCerts.Engines.Windows;

public interface IWindowsCodeSigningPolicyProvider {
	string ProviderName { get; }
	void ApplyAdditionalPolicy(IReadOnlyList<LoadedCertEntry> codeSigningEntries);
	void RemoveAdditionalPolicy(IReadOnlyList<string> ownedSha256);
}

public sealed class DisallowedOnlyCodeSigningPolicyProvider : IWindowsCodeSigningPolicyProvider {
	public static readonly DisallowedOnlyCodeSigningPolicyProvider Instance = new();

	public string ProviderName => "DisallowedStoreOnly";

	public void ApplyAdditionalPolicy(IReadOnlyList<LoadedCertEntry> codeSigningEntries) {
		// v1 relies solely on Windows Disallowed store; WDAC deny-only is reserved for a future version.
	}

	public void RemoveAdditionalPolicy(IReadOnlyList<string> ownedSha256) {
		// No additional policy to remove in v1.
	}
}