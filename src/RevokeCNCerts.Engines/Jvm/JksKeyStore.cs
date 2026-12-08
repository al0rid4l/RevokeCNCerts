using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;

using RevokeCNCerts.Core.Orchestration;

namespace RevokeCNCerts.Engines.Jvm;

public sealed record JksTrustedCertEntry(string Alias, long TimestampMs, string CertType, byte[] RawDer);

internal sealed record JksRawPrivateKeyEntry(string Alias, long TimestampMs, byte[] EncodedKey, IReadOnlyList<(string CertType, byte[] RawDer)> Chain);

public sealed class JksKeyStore {
	public const uint Magic = 0xFEEDFEEDu;
	private const uint Version1 = 1u;
	private const uint Version2 = 2u;
	private const uint TagPrivateKey = 1u;
	private const uint TagTrustedCert = 2u;
	private const int MinEntryBytes = 18;
	private static readonly byte[] IntegrityWhitener = "Mighty Aphrodite"u8.ToArray();

	public uint Version { get; }
	public List<JksTrustedCertEntry> TrustedCerts { get; }
	internal List<JksRawPrivateKeyEntry> PrivateKeys { get; }

	public JksKeyStore(
		uint version = Version2,
		List<JksTrustedCertEntry>? trustedCerts = null)
		: this(version, trustedCerts, null) {
	}

	internal JksKeyStore(
		uint version,
		List<JksTrustedCertEntry>? trustedCerts,
		List<JksRawPrivateKeyEntry>? privateKeys) {
		Version = version;
		TrustedCerts = trustedCerts ?? [];
		PrivateKeys = privateKeys ?? [];
	}

	public static bool IsJksFile(string path) {
		if (!File.Exists(path)) {
			return false;
		}

		Span<byte> header = stackalloc byte[4];
		using var fs = File.OpenRead(path);
		return fs.Read(header) == 4 && BinaryPrimitives.ReadUInt32BigEndian(header) == Magic;
	}

	public static JksKeyStore Load(string path, string password = "changeit") {
		var bytes = File.ReadAllBytes(path);
		return Parse(bytes, password);
	}

	public static JksKeyStore Parse(ReadOnlySpan<byte> data, string? password = "changeit") {
		if (data.Length < 32) {
			throw new AdapterOperationException("Invalid JKS file: truncated header/digest.");
		}

		var body = data[..^20];
		var storedDigest = data[^20..];

		if (password is not null) {
			var computed = ComputeIntegrityDigest(body, password);
			if (!CryptographicOperations.FixedTimeEquals(computed, storedDigest)) {
				throw new AdapterOperationException("JKS integrity check failed (wrong storepass or tampered cacerts).");
			}
		}

		var offset = 0;
		var magic = ReadUInt32BigEndian(body, ref offset);
		if (magic != Magic) {
			throw new AdapterOperationException($"Invalid JKS magic 0x{magic:X8}.");
		}

		var version = ReadUInt32BigEndian(body, ref offset);
		if (version is not (Version1 or Version2)) {
			throw new AdapterOperationException($"Unsupported JKS version {version}.");
		}

		var entryCount = ReadInt32BigEndian(body, ref offset);
		if (entryCount < 0 || entryCount > (body.Length - offset) / MinEntryBytes) {
			throw new AdapterOperationException($"Invalid JKS entry count {entryCount}.");
		}

		var trusted = new List<JksTrustedCertEntry>(entryCount);
		var privateKeys = new List<JksRawPrivateKeyEntry>();

		for (var i = 0; i < entryCount; i++) {
			var tag = ReadUInt32BigEndian(body, ref offset);
			var alias = ReadJavaModifiedUtf(body, ref offset);
			var timestamp = ReadInt64BigEndian(body, ref offset);

			if (tag == TagTrustedCert) {
				var certType = version == Version2 ? ReadJavaModifiedUtf(body, ref offset) : "X.509";
				var der = ReadByteArray(body, ref offset);
				trusted.Add(new JksTrustedCertEntry(alias, timestamp, certType, der));
			}
			else if (tag == TagPrivateKey) {
				var encodedKey = ReadByteArray(body, ref offset);
				var chainCount = ReadInt32BigEndian(body, ref offset);
				if (chainCount < 0 || chainCount > (body.Length - offset) / 4) {
					throw new AdapterOperationException("Invalid JKS certificate chain length.");
				}

				var chain = new List<(string CertType, byte[] RawDer)>(chainCount);
				for (var c = 0; c < chainCount; c++) {
					var certType = version == Version2 ? ReadJavaModifiedUtf(body, ref offset) : "X.509";
					var der = ReadByteArray(body, ref offset);
					chain.Add((certType, der));
				}

				privateKeys.Add(new JksRawPrivateKeyEntry(alias, timestamp, encodedKey, chain));
			}
			else {
				throw new AdapterOperationException($"Unknown JKS entry tag {tag}.");
			}
		}

		if (offset != body.Length) {
			throw new AdapterOperationException($"Trailing unparsed bytes in JKS stream ({body.Length - offset} bytes).");
		}

		return new JksKeyStore(version, trusted, privateKeys);
	}

	public byte[] Serialize(string password = "changeit") {
		using var ms = new MemoryStream();
		WriteUInt32BigEndian(ms, Magic);
		WriteUInt32BigEndian(ms, Version);
		WriteInt32BigEndian(ms, PrivateKeys.Count + TrustedCerts.Count);

		foreach (var pk in PrivateKeys) {
			WriteUInt32BigEndian(ms, TagPrivateKey);
			WriteJavaModifiedUtf(ms, pk.Alias);
			WriteInt64BigEndian(ms, pk.TimestampMs);
			WriteByteArray(ms, pk.EncodedKey);
			WriteInt32BigEndian(ms, pk.Chain.Count);
			foreach (var (certType, rawDer) in pk.Chain) {
				if (Version == Version2) {
					WriteJavaModifiedUtf(ms, certType);
				}

				WriteByteArray(ms, rawDer);
			}
		}

		foreach (var tc in TrustedCerts) {
			WriteUInt32BigEndian(ms, TagTrustedCert);
			WriteJavaModifiedUtf(ms, tc.Alias);
			WriteInt64BigEndian(ms, tc.TimestampMs);
			if (Version == Version2) {
				WriteJavaModifiedUtf(ms, string.IsNullOrEmpty(tc.CertType) ? "X.509" : tc.CertType);
			}

			WriteByteArray(ms, tc.RawDer);
		}

		var body = ms.ToArray();
		var digest = ComputeIntegrityDigest(body, password);
		var result = new byte[body.Length + digest.Length];
		Buffer.BlockCopy(body, 0, result, 0, body.Length);
		Buffer.BlockCopy(digest, 0, result, body.Length, digest.Length);
		return result;
	}

	private static byte[] ComputeIntegrityDigest(ReadOnlySpan<byte> body, string password) {
		var pwBytes = Encoding.BigEndianUnicode.GetBytes(password);
		using var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
		sha1.AppendData(pwBytes);
		sha1.AppendData(IntegrityWhitener);
		sha1.AppendData(body);
		return sha1.GetHashAndReset();
	}

	private static uint ReadUInt32BigEndian(ReadOnlySpan<byte> buf, ref int offset) {
		EnsureAvailable(buf, offset, 4);
		var val = BinaryPrimitives.ReadUInt32BigEndian(buf.Slice(offset, 4));
		offset += 4;
		return val;
	}

	private static int ReadInt32BigEndian(ReadOnlySpan<byte> buf, ref int offset) {
		EnsureAvailable(buf, offset, 4);
		var val = BinaryPrimitives.ReadInt32BigEndian(buf.Slice(offset, 4));
		offset += 4;
		return val;
	}

	private static long ReadInt64BigEndian(ReadOnlySpan<byte> buf, ref int offset) {
		EnsureAvailable(buf, offset, 8);
		var val = BinaryPrimitives.ReadInt64BigEndian(buf.Slice(offset, 8));
		offset += 8;
		return val;
	}

	internal static string ReadJavaModifiedUtf(ReadOnlySpan<byte> buf, ref int offset) {
		EnsureAvailable(buf, offset, 2);
		var len = BinaryPrimitives.ReadUInt16BigEndian(buf.Slice(offset, 2));
		offset += 2;
		EnsureAvailable(buf, offset, len);
		var slice = buf.Slice(offset, len);
		offset += len;

		var chars = new char[len];
		var charCount = 0;
		var i = 0;
		while (i < slice.Length) {
			var b0 = slice[i];
			if ((b0 & 0x80) == 0) {
				chars[charCount++] = (char)b0;
				i++;
			}
			else if ((b0 & 0xE0) == 0xC0) {
				if (i + 1 >= slice.Length || (slice[i + 1] & 0xC0) != 0x80) {
					throw new AdapterOperationException("Invalid Modified UTF-8 2-byte sequence in JKS.");
				}

				chars[charCount++] = (char)(((b0 & 0x1F) << 6) | (slice[i + 1] & 0x3F));
				i += 2;
			}
			else if ((b0 & 0xF0) == 0xE0) {
				if (i + 2 >= slice.Length || (slice[i + 1] & 0xC0) != 0x80 || (slice[i + 2] & 0xC0) != 0x80) {
					throw new AdapterOperationException("Invalid Modified UTF-8 3-byte sequence in JKS.");
				}

				chars[charCount++] = (char)(((b0 & 0x0F) << 12) | ((slice[i + 1] & 0x3F) << 6) | (slice[i + 2] & 0x3F));
				i += 3;
			}
			else {
				throw new AdapterOperationException($"Invalid Modified UTF-8 lead byte 0x{b0:X2} in JKS.");
			}
		}

		return new string(chars, 0, charCount);
	}

	internal static void WriteJavaModifiedUtf(Stream stream, string value) {
		var byteLen = 0;
		foreach (var ch in value) {
			if (ch is >= '\u0001' and <= '\u007F') {
				byteLen += 1;
			}
			else if (ch <= '\u07FF') {
				byteLen += 2;
			}
			else {
				byteLen += 3;
			}
		}

		if (byteLen > ushort.MaxValue) {
			throw new AdapterOperationException($"JKS Modified UTF-8 string exceeds 65535 bytes: '{value[..32]}...'.");
		}

		Span<byte> lenBuf = stackalloc byte[2];
		BinaryPrimitives.WriteUInt16BigEndian(lenBuf, (ushort)byteLen);
		stream.Write(lenBuf);

		var encoded = new byte[byteLen];
		var pos = 0;
		foreach (var ch in value) {
			if (ch is >= '\u0001' and <= '\u007F') {
				encoded[pos++] = (byte)ch;
			}
			else if (ch <= '\u07FF') {
				encoded[pos++] = (byte)(0xC0 | ((ch >> 6) & 0x1F));
				encoded[pos++] = (byte)(0x80 | (ch & 0x3F));
			}
			else {
				encoded[pos++] = (byte)(0xE0 | ((ch >> 12) & 0x0F));
				encoded[pos++] = (byte)(0x80 | ((ch >> 6) & 0x3F));
				encoded[pos++] = (byte)(0x80 | (ch & 0x3F));
			}
		}

		stream.Write(encoded);
	}

	private static byte[] ReadByteArray(ReadOnlySpan<byte> buf, ref int offset) {
		var len = ReadInt32BigEndian(buf, ref offset);
		if (len < 0) {
			throw new AdapterOperationException("Invalid negative length in JKS stream.");
		}

		EnsureAvailable(buf, offset, len);
		var bytes = buf.Slice(offset, len).ToArray();
		offset += len;
		return bytes;
	}

	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	private static void EnsureAvailable(ReadOnlySpan<byte> buf, int offset, int needed) {
		if (needed < 0 || offset > buf.Length - needed) {
			throw new AdapterOperationException("Unexpected end of JKS stream.");
		}
	}

	private static void WriteUInt32BigEndian(Stream stream, uint value) {
		Span<byte> buf = stackalloc byte[4];
		BinaryPrimitives.WriteUInt32BigEndian(buf, value);
		stream.Write(buf);
	}

	private static void WriteInt32BigEndian(Stream stream, int value) {
		Span<byte> buf = stackalloc byte[4];
		BinaryPrimitives.WriteInt32BigEndian(buf, value);
		stream.Write(buf);
	}

	private static void WriteInt64BigEndian(Stream stream, long value) {
		Span<byte> buf = stackalloc byte[8];
		BinaryPrimitives.WriteInt64BigEndian(buf, value);
		stream.Write(buf);
	}

	private static void WriteByteArray(Stream stream, byte[] bytes) {
		WriteInt32BigEndian(stream, bytes.Length);
		stream.Write(bytes);
	}
}
