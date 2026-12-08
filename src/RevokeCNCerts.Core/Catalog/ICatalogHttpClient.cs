namespace RevokeCNCerts.Core.Catalog;

public interface ICatalogHttpClient {
	Task<byte[]> GetBytesAsync(Uri url, CancellationToken ct);
}