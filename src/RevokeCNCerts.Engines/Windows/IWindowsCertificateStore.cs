using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using RevokeCNCerts.Core.Crypto;

namespace RevokeCNCerts.Engines.Windows;

public interface IWindowsCertificateStore {
	IReadOnlySet<string> ListDisallowedSha256(StoreLocation location);
	void AddToDisallowed(StoreLocation location, byte[] rawDer);
	bool RemoveFromDisallowed(StoreLocation location, string sha256);
}

[SupportedOSPlatform("windows")]
public sealed class NativeWindowsCertificateStore : IWindowsCertificateStore {
	public IReadOnlySet<string> ListDisallowedSha256(StoreLocation location) {
		var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
		using var store = new X509Store(StoreName.Disallowed, location);
		try {
			store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
		}
		catch (CryptographicException) {
			return result;
		}

		var certs = store.Certificates;
		foreach (var cert in certs) {
			try {
				result.Add(X509CertificateHelper.ComputeSha256Hex(cert.RawData));
			}
			finally {
				cert.Dispose();
			}
		}

		return result;
	}

	public void AddToDisallowed(StoreLocation location, byte[] rawDer) {
		using var store = new X509Store(StoreName.Disallowed, location);
		store.Open(OpenFlags.ReadWrite);
		using var cert = X509CertificateLoader.LoadCertificate(rawDer);
		store.Add(cert);
	}

	public bool RemoveFromDisallowed(StoreLocation location, string sha256) {
		using var store = new X509Store(StoreName.Disallowed, location);
		try {
			store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
		}
		catch (CryptographicException) {
			return false;
		}

		var removed = false;
		var certs = store.Certificates;
		foreach (var cert in certs) {
			try {
				var actual = X509CertificateHelper.ComputeSha256Hex(cert.RawData);
				if (string.Equals(actual, sha256, StringComparison.OrdinalIgnoreCase)) {
					store.Remove(cert);
					removed = true;
				}
			}
			finally {
				cert.Dispose();
			}
		}

		return removed;
	}
}