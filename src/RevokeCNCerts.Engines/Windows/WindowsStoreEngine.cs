using System.Security.Cryptography.X509Certificates;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;

namespace RevokeCNCerts.Engines.Windows;

public sealed class WindowsStoreEngine(
	IWindowsCertificateStore store,
	IWindowsCodeSigningPolicyProvider codeSigningPolicy) {
	public string CodeSigningProviderName => codeSigningPolicy.ProviderName;

	public IReadOnlySet<string> ListDisallowed(StoreLocation location) =>
		store.ListDisallowedSha256(location);

	public IReadOnlyList<string> AddDisallowed(StoreLocation location, IReadOnlyList<byte[]> rawDerCerts) {
		var added = new List<string>(rawDerCerts.Count);
		foreach (var der in rawDerCerts) {
			store.AddToDisallowed(location, der);
			added.Add(X509CertificateHelper.ComputeSha256Hex(der));
		}

		return added;
	}

	public IReadOnlyList<string> RemoveDisallowed(StoreLocation location, IReadOnlyList<string> sha256List) {
		var removed = new List<string>(sha256List.Count);
		foreach (var sha in sha256List) {
			if (store.RemoveFromDisallowed(location, sha)) {
				removed.Add(sha);
			}
		}

		return removed;
	}

	public void ApplyCodeSigningPolicy(IReadOnlyList<LoadedCertEntry> codeSigningEntries) =>
		codeSigningPolicy.ApplyAdditionalPolicy(codeSigningEntries);

	public void RemoveCodeSigningPolicy(IReadOnlyList<string> ownedSha256) =>
		codeSigningPolicy.RemoveAdditionalPolicy(ownedSha256);
}