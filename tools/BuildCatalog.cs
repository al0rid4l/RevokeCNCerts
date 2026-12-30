#!/usr/bin/env dotnet
#:property RestorePackagesWithLockFile=false
#:property RestoreLockedMode=false
#:property PublishAot=false
#:project ../src/RevokeCNCerts.Core/RevokeCNCerts.Core.csproj
#:include CcadbRules.cs

using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

using RevokeCNCerts.Core.Catalog;
using RevokeCNCerts.Core.Crypto;
using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Serialization;

var ccadbCsvFiles = new List<string>();
string? baseRootsFile = null;
string? manualEntriesFile = null;
int? serial = null;
var version = DateTimeOffset.UtcNow.ToString("yyyy.MM.dd", CultureInfo.InvariantCulture);
var keyId = "official-2026-primary";
string? signingKeyFile = null;
string? outputDir = null;

for (var i = 0; i < args.Length; i++) {
	switch (args[i]) {
		case "--ccadb-csv" when i + 1 < args.Length:
			ccadbCsvFiles.Add(args[++i]);
			break;
		case "--base-roots" when i + 1 < args.Length:
			baseRootsFile = args[++i];
			break;
		case "--manual-entries" when i + 1 < args.Length:
			manualEntriesFile = args[++i];
			break;
		case "--serial" when i + 1 < args.Length:
			if (!int.TryParse(args[++i], NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedSerial)) {
				Console.Error.WriteLine("Invalid --serial integer.");
				return 1;
			}

			serial = parsedSerial;
			break;
		case "--version" when i + 1 < args.Length:
			version = args[++i];
			break;
		case "--key-id" when i + 1 < args.Length:
			keyId = args[++i];
			break;
		case "--signing-key" when i + 1 < args.Length:
			signingKeyFile = args[++i];
			break;
		case "--output" when i + 1 < args.Length:
			outputDir = args[++i];
			break;
		case "-h" or "--help":
			Console.WriteLine("Usage: dotnet tools/BuildCatalog.cs -- --ccadb-csv <csv> --serial <n> --output <dir> [--base-roots <pem>] [--manual-entries <json>] [--version <ver>] [--key-id <id>] [--signing-key <pem>]");
			return 0;
		default:
			Console.Error.WriteLine($"Unknown or incomplete option: {args[i]}");
			return 1;
	}
}

if (serial is null or <= 0) {
	Console.Error.WriteLine("--serial must be a positive integer.");
	return 1;
}

if (string.IsNullOrWhiteSpace(outputDir)) {
	Console.Error.WriteLine("--output is required.");
	return 1;
}

if (ccadbCsvFiles.Count == 0 && string.IsNullOrWhiteSpace(manualEntriesFile)) {
	Console.Error.WriteLine("Provide at least one of --ccadb-csv or --manual-entries.");
	return 1;
}

var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
var resolvedOut = Path.GetFullPath(outputDir);
var certsDir = Path.Combine(resolvedOut, "certs");
Directory.CreateDirectory(certsDir);

// Remove stale PEM files when reusing an existing output directory.
foreach (var oldPem in Directory.EnumerateFiles(certsDir, "*.pem")) {
	File.Delete(oldPem);
}

var ccadbRows = new List<(Dictionary<string, string> Row, ParsedCcadbCert Parsed, bool HasMozCol, bool HasBitsCol, bool IsRemovedOrIntermCsv)>();
foreach (var csvPath in ccadbCsvFiles) {
	var (headers, rows) = Rfc4180CsvReader.ReadFile(csvPath);
	var headerSet = new HashSet<string>(headers, StringComparer.Ordinal);
	var hasMozCol = headerSet.Contains("Mozilla Status");
	var hasBitsCol = headerSet.Contains("Trust Bits") || headerSet.Contains("Trust Bits for Root Cert");
	var isRemovedOrIntermCsv = headerSet.Contains("NSS Release When Removed")
		|| headerSet.Contains("Removal Bug No. or Date")
		|| headerSet.Contains("Parent Name");

	foreach (var row in rows) {
		var rawPem = CcadbRules.FirstNonEmpty(row, "PEM Info", "PEM");
		var pem = CcadbRules.ExtractPemBlock(rawPem);
		if (pem is null) {
			continue;
		}

		ccadbRows.Add((row, CcadbRules.ParseCertificate(pem), hasMozCol, hasBitsCol, isRemovedOrIntermCsv));
	}
}

var matchedBySha = new Dictionary<string, (CertEntry Entry, ParsedCcadbCert Parsed)>(StringComparer.OrdinalIgnoreCase);
var rootSpkiMap = new Dictionary<string, (CertRegion Region, string Org)>(StringComparer.OrdinalIgnoreCase);
var spkiToRegionOrg = new Dictionary<string, (CertRegion Region, string Org, bool IsRoot)>(StringComparer.OrdinalIgnoreCase);

// Pass 1: Index all self-signed target Root CAs first so rootSpkiMap is complete regardless of CSV row order.
foreach (var (row, parsed, _, _, _) in ccadbRows) {
	var recType = CcadbRules.GetField(row, "Certificate Record Type").ToLowerInvariant();
	if (!parsed.IsSelfSigned || recType.Contains("intermediate", StringComparison.Ordinal)) {
		continue;
	}

	var owner = CcadbRules.FirstNonEmpty(row, "CA Owner", "Owner", "Certificate Issuer Organization");
	var name = CcadbRules.FirstNonEmpty(row, "Certificate Name", "Common Name or Certificate Name", "Root Certificate Name", "Certificate Subject Common Name");
	if (name.Length == 0) {
		name = parsed.Cert.Subject.Length > 0 ? parsed.Cert.Subject : parsed.Cert.Sha256[..12];
	}

	var regionOpt = CcadbRules.ClassifyPrimaryRegion(parsed, owner, name);
	if (regionOpt is not { } region) {
		continue;
	}

	var org = owner.Length > 0 ? owner : name;
	var entry = new CertEntry(
		Id: CcadbRules.MakeSlug(CcadbRules.RegionSlug(region), name, parsed.Cert.Sha256),
		Name: name,
		Org: org,
		Sha256: parsed.Cert.Sha256,
		Sha1: parsed.Cert.Sha1,
		SpkiSha256: parsed.Cert.SpkiSha256,
		Region: region,
		Category: CertCategory.RootCa,
		Severity: CertSeverity.High,
		Tier: null,
		Platforms: ["all"],
		NotBefore: parsed.Cert.NotBefore,
		NotAfter: parsed.Cert.NotAfter,
		CertPath: $"certs/{parsed.Cert.Sha256}.pem",
		Source: "CCADB",
		Notes: $"Matched by Country/Owner ({(recType.Length > 0 ? recType : "ccadb")})");

	matchedBySha[parsed.Cert.Sha256] = (entry, parsed);
	rootSpkiMap[parsed.Cert.SpkiSha256] = (region, org);
	spkiToRegionOrg[parsed.Cert.SpkiSha256] = (region, org, true);
}

// Pass 2: Classify remaining certificates. Non-self-signed certificates sharing a target root's spki_sha256
// are ALWAYS cross_signed_ca bound to the target root's canonical Org (never foreign issuer CA Owner).
foreach (var (row, parsed, _, _, _) in ccadbRows) {
	if (matchedBySha.ContainsKey(parsed.Cert.Sha256)) {
		continue;
	}

	var owner = CcadbRules.FirstNonEmpty(row, "CA Owner", "Owner", "Certificate Issuer Organization");
	var name = CcadbRules.FirstNonEmpty(row, "Certificate Name", "Common Name or Certificate Name", "Root Certificate Name", "Certificate Subject Common Name");
	if (name.Length == 0) {
		name = parsed.Cert.Subject.Length > 0 ? parsed.Cert.Subject : parsed.Cert.Sha256[..12];
	}

	if (CcadbRules.IsTaiwanCert(parsed, owner, name)) {
		continue;
	}

	if (!parsed.IsSelfSigned && rootSpkiMap.TryGetValue(parsed.Cert.SpkiSha256, out var rootCorr)) {
		var issuerNote = owner.Length > 0 && !string.Equals(owner, rootCorr.Org, StringComparison.OrdinalIgnoreCase)
			? $" (cross-signed by {owner})"
			: string.Empty;
		var crossEntry = new CertEntry(
			Id: CcadbRules.MakeSlug($"{CcadbRules.RegionSlug(rootCorr.Region)}-xsign", name, parsed.Cert.Sha256),
			Name: name,
			Org: rootCorr.Org,
			Sha256: parsed.Cert.Sha256,
			Sha1: parsed.Cert.Sha1,
			SpkiSha256: parsed.Cert.SpkiSha256,
			Region: rootCorr.Region,
			Category: CertCategory.CrossSignedCa,
			Severity: CertSeverity.High,
			Tier: null,
			Platforms: ["all"],
			NotBefore: parsed.Cert.NotBefore,
			NotAfter: parsed.Cert.NotAfter,
			CertPath: $"certs/{parsed.Cert.Sha256}.pem",
			Source: "CCADB (spki_sha256 cross-sign correlation)",
			Notes: $"Correlated cross-signed root sharing SPKI {parsed.Cert.SpkiSha256[..16]}...{issuerNote}");

		matchedBySha[parsed.Cert.Sha256] = (crossEntry, parsed);
		continue;
	}

	var recType = CcadbRules.GetField(row, "Certificate Record Type").ToLowerInvariant();
	var regionOpt = CcadbRules.ClassifyPrimaryRegion(parsed, owner, name);
	if (regionOpt is not { } region) {
		continue;
	}

	var category = recType.Contains("root", StringComparison.Ordinal) && !parsed.IsSelfSigned
		? CertCategory.CrossSignedCa
		: CertCategory.IntermediateCa;

	var org = owner.Length > 0 ? owner : name;
	var entry = new CertEntry(
		Id: CcadbRules.MakeSlug(CcadbRules.RegionSlug(region), name, parsed.Cert.Sha256),
		Name: name,
		Org: org,
		Sha256: parsed.Cert.Sha256,
		Sha1: parsed.Cert.Sha1,
		SpkiSha256: parsed.Cert.SpkiSha256,
		Region: region,
		Category: category,
		Severity: CertSeverity.High,
		Tier: null,
		Platforms: ["all"],
		NotBefore: parsed.Cert.NotBefore,
		NotAfter: parsed.Cert.NotAfter,
		CertPath: $"certs/{parsed.Cert.Sha256}.pem",
		Source: "CCADB",
		Notes: $"Matched by Country/Owner ({(recType.Length > 0 ? recType : "ccadb")})");

	matchedBySha[parsed.Cert.Sha256] = (entry, parsed);
	if (!spkiToRegionOrg.ContainsKey(parsed.Cert.SpkiSha256)) {
		spkiToRegionOrg[parsed.Cert.SpkiSha256] = (region, org, false);
	}
}

// Pass 3: Secondary SPKI correlation for any remaining cross-signed intermediates sharing SPKI with a Pass 2 entry.
foreach (var (row, parsed, _, _, _) in ccadbRows) {
	if (matchedBySha.ContainsKey(parsed.Cert.Sha256)) {
		continue;
	}

	var owner = CcadbRules.FirstNonEmpty(row, "CA Owner", "Owner", "Certificate Issuer Organization");
	var name = CcadbRules.FirstNonEmpty(row, "Certificate Name", "Common Name or Certificate Name", "Root Certificate Name", "Certificate Subject Common Name");
	if (name.Length == 0) {
		name = parsed.Cert.Subject.Length > 0 ? parsed.Cert.Subject : parsed.Cert.Sha256[..12];
	}

	if (CcadbRules.IsTaiwanCert(parsed, owner, name)) {
		continue;
	}

	if (!spkiToRegionOrg.TryGetValue(parsed.Cert.SpkiSha256, out var corr)) {
		continue;
	}

	var entry = new CertEntry(
		Id: CcadbRules.MakeSlug($"{CcadbRules.RegionSlug(corr.Region)}-xsign", name, parsed.Cert.Sha256),
		Name: name,
		Org: corr.Org,
		Sha256: parsed.Cert.Sha256,
		Sha1: parsed.Cert.Sha1,
		SpkiSha256: parsed.Cert.SpkiSha256,
		Region: corr.Region,
		Category: CertCategory.CrossSignedCa,
		Severity: CertSeverity.High,
		Tier: null,
		Platforms: ["all"],
		NotBefore: parsed.Cert.NotBefore,
		NotAfter: parsed.Cert.NotAfter,
		CertPath: $"certs/{parsed.Cert.Sha256}.pem",
		Source: "CCADB (spki_sha256 cross-sign correlation)",
		Notes: $"Correlated cross-signed certificate sharing SPKI {parsed.Cert.SpkiSha256[..16]}...");

	matchedBySha[parsed.Cert.Sha256] = (entry, parsed);
}

// Optional Pass 3: Merge supplementary manual entries (with path-containment check).
if (!string.IsNullOrWhiteSpace(manualEntriesFile)) {
	var manualFull = Path.GetFullPath(manualEntriesFile);
	var manualBase = Path.GetDirectoryName(manualFull) ?? Directory.GetCurrentDirectory();
	var manualBaseWithSep = manualBase.EndsWith(Path.DirectorySeparatorChar)
		? manualBase
		: manualBase + Path.DirectorySeparatorChar;
	var pathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

	var manualItems = JsonSerializer.Deserialize(File.ReadAllBytes(manualFull), ToolsJsonContext.Default.ListManualCatalogEntry) ?? [];
	foreach (var item in manualItems) {
		var pemFull = Path.GetFullPath(Path.Combine(manualBase, item.PemFile));
		if (!pemFull.StartsWith(manualBaseWithSep, pathComparison)) {
			throw new InvalidOperationException($"Path traversal rejected in manual entry pem_file '{item.PemFile}'.");
		}

		var pem = CcadbRules.ExtractPemBlock(File.ReadAllText(pemFull, Encoding.UTF8))
			?? throw new InvalidOperationException($"Invalid PEM in manual entry '{pemFull}'.");
		var parsed = CcadbRules.ParseCertificate(pem);
		if (CcadbRules.IsTaiwanCert(parsed, item.Org, item.Name)) {
			throw new InvalidOperationException($"Refusing Taiwan (C=TW) certificate in manual entries: {parsed.Cert.Subject}");
		}

		var entry = new CertEntry(
			Id: item.Id,
			Name: item.Name,
			Org: item.Org,
			Sha256: parsed.Cert.Sha256,
			Sha1: parsed.Cert.Sha1,
			SpkiSha256: parsed.Cert.SpkiSha256,
			Region: item.Region,
			Category: item.Category,
			Severity: item.Severity,
			Tier: item.Tier,
			Platforms: item.Platforms ?? ["all"],
			NotBefore: parsed.Cert.NotBefore,
			NotAfter: parsed.Cert.NotAfter,
			CertPath: $"certs/{parsed.Cert.Sha256}.pem",
			Source: item.Source ?? "Manual",
			Notes: item.Notes ?? string.Empty);

		matchedBySha[parsed.Cert.Sha256] = (entry, parsed);
	}
}

// Fail-closed guard: verify zero Taiwan (C=TW) certificates entered the catalog.
foreach (var (_, parsed) in matchedBySha.Values) {
	if (parsed.Cert.IsTaiwanSubject || parsed.Countries.Contains("TW", StringComparer.OrdinalIgnoreCase)) {
		throw new InvalidOperationException($"Fail-closed violation: Taiwan certificate leaked into catalog: {parsed.Cert.Subject}");
	}
}

// Write individual PEM files deterministically sorted by sha256.
var sortedShas = matchedBySha.Keys.OrderBy(static s => s, StringComparer.Ordinal).ToList();
var entries = new List<CertEntry>(sortedShas.Count);
var checksumTargets = new List<string>(sortedShas.Count);

foreach (var sha in sortedShas) {
	var (entry, parsed) = matchedBySha[sha];
	entries.Add(entry);
	var rel = $"certs/{sha}.pem";
	File.WriteAllText(Path.Combine(resolvedOut, "certs", $"{sha}.pem"), parsed.Pem, utf8NoBom);
	checksumTargets.Add(rel);
}

// Build base-roots.pem (from --base-roots or active Mozilla-included Websites roots in CCADB CSV).
var baseRootsPath = Path.Combine(resolvedOut, "base-roots.pem");
if (!string.IsNullOrWhiteSpace(baseRootsFile)) {
	File.WriteAllBytes(baseRootsPath, File.ReadAllBytes(baseRootsFile));
}
else {
	var nowUtc = DateTimeOffset.UtcNow;
	var seenRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
	var rootPems = new List<string>();
	foreach (var (row, parsed, hasMozCol, hasBitsCol, isRemovedOrIntermCsv) in ccadbRows) {
		if (CcadbRules.IsEligibleBaseRoot(row, parsed, hasMozCol, hasBitsCol, isRemovedOrIntermCsv, nowUtc)
			&& seenRoots.Add(parsed.Cert.Sha256)) {
			rootPems.Add(parsed.Pem);
		}
	}

	File.WriteAllText(baseRootsPath, string.Concat(rootPems), utf8NoBom);
}

// Write index.json.
var catalogIndex = new CatalogIndex(1, serial.Value, CcadbRules.CreateStandardPresets(), entries);
var indexBytes = utf8NoBom.GetBytes(JsonSerializer.Serialize(catalogIndex, CoreJsonContext.Default.CatalogIndex) + "\n");
File.WriteAllBytes(Path.Combine(resolvedOut, "index.json"), indexBytes);

// Write checksums.sha256 (index.json, base-roots.pem, and all certs/*.pem).
var allHashedFiles = new List<string>(checksumTargets.Count + 2) { "index.json", "base-roots.pem" };
allHashedFiles.AddRange(checksumTargets);
var checksumLines = new List<string>(allHashedFiles.Count);
var manifestHashes = new Dictionary<string, string>(StringComparer.Ordinal);

foreach (var rel in allHashedFiles) {
	var diskPath = Path.Combine(resolvedOut, rel.Replace('/', Path.DirectorySeparatorChar));
	var digest = X509CertificateHelper.ComputeSha256Hex(File.ReadAllBytes(diskPath));
	checksumLines.Add($"{digest}  {rel}");
	if (rel is "index.json" or "base-roots.pem") {
		manifestHashes[rel] = digest;
	}
}

var checksumsBytes = utf8NoBom.GetBytes(string.Join('\n', checksumLines) + "\n");
File.WriteAllBytes(Path.Combine(resolvedOut, "checksums.sha256"), checksumsBytes);
manifestHashes["checksums.sha256"] = X509CertificateHelper.ComputeSha256Hex(checksumsBytes);

// Build deterministic catalog.zip for flat-asset hosts (e.g. GitHub Releases).
var archivePath = Path.Combine(resolvedOut, "catalog.zip");
var fixedTime = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
var archiveFiles = new List<string>(checksumTargets.Count + 3) { "index.json", "base-roots.pem", "checksums.sha256" };
archiveFiles.AddRange(checksumTargets);

using (var zipStream = File.Create(archivePath))
using (var zip = new ZipArchive(zipStream, ZipArchiveMode.Create, leaveOpen: false)) {
	foreach (var rel in archiveFiles) {
		var diskPath = Path.Combine(resolvedOut, rel.Replace('/', Path.DirectorySeparatorChar));
		var zipEntry = zip.CreateEntry(rel, CompressionLevel.Optimal);
		zipEntry.LastWriteTime = fixedTime;
		using var entryStream = zipEntry.Open();
		var content = File.ReadAllBytes(diskPath);
		entryStream.Write(content, 0, content.Length);
	}
}

manifestHashes["catalog.zip"] = X509CertificateHelper.ComputeSha256Hex(File.ReadAllBytes(archivePath));

// Write release-manifest.json.
var manifest = new ReleaseManifest(1, version, serial.Value, keyId, DateTimeOffset.UtcNow, manifestHashes);
var manifestBytes = utf8NoBom.GetBytes(JsonSerializer.Serialize(manifest, CoreJsonContext.Default.ReleaseManifest) + "\n");
File.WriteAllBytes(Path.Combine(resolvedOut, "release-manifest.json"), manifestBytes);

// Sign release-manifest.json with ECDSA P-256 (RFC 3279 DER -> Base64).
if (!string.IsNullOrWhiteSpace(signingKeyFile)) {
	using var ecdsa = ECDsa.Create();
	ecdsa.ImportFromPem(File.ReadAllText(signingKeyFile, Encoding.UTF8));
	var sigDer = ecdsa.SignData(manifestBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
	File.WriteAllText(Path.Combine(resolvedOut, "release-manifest.json.sig"), Convert.ToBase64String(sigDer) + "\n", Encoding.ASCII);
}

// Self-check generated catalog using the real Core CatalogLoader.
_ = CatalogLoader.LoadAndVerify(resolvedOut);

Console.WriteLine($"Built catalog serial={serial.Value} entries={entries.Count} (signed={!string.IsNullOrWhiteSpace(signingKeyFile)}) -> {resolvedOut}");
return 0;
