#!/usr/bin/env dotnet
#:property RestorePackagesWithLockFile=false
#:property RestoreLockedMode=false
#:property PublishAot=false

using System.Security.Cryptography;
using System.Text;

string? privateOut = null;
string? publicOut = null;

for (var i = 0; i < args.Length; i++) {
	switch (args[i]) {
		case "--private-out" when i + 1 < args.Length:
			privateOut = args[++i];
			break;
		case "--public-out" when i + 1 < args.Length:
			publicOut = args[++i];
			break;
		case "-h" or "--help":
			Console.WriteLine("Usage: dotnet tools/GenerateSigningKey.cs -- --private-out <path> --public-out <path>");
			return 0;
		default:
			Console.Error.WriteLine($"Unknown or incomplete option: {args[i]}");
			return 1;
	}
}

if (string.IsNullOrWhiteSpace(privateOut) || string.IsNullOrWhiteSpace(publicOut)) {
	Console.Error.WriteLine("Both --private-out and --public-out are required.");
	return 1;
}

var privPath = Path.GetFullPath(privateOut);
var pubPath = Path.GetFullPath(publicOut);

if (Path.GetDirectoryName(privPath) is { Length: > 0 } privDir) {
	Directory.CreateDirectory(privDir);
}

if (Path.GetDirectoryName(pubPath) is { Length: > 0 } pubDir) {
	Directory.CreateDirectory(pubDir);
}

using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
File.WriteAllText(privPath, ecdsa.ExportPkcs8PrivateKeyPem() + "\n", utf8NoBom);
File.WriteAllText(pubPath, ecdsa.ExportSubjectPublicKeyInfoPem() + "\n", utf8NoBom);

Console.WriteLine("Generated ECDSA P-256 keypair:");
Console.WriteLine($"  private: {privPath}");
Console.WriteLine($"  public:  {pubPath}");
return 0;
