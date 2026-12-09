# RevokeCNCerts.Engines

Reusable low-level trust store, bundle, NSS (`cert9.db`/`key4.db` PBMAC1-signed distrust), JVM `cacerts` (JKS & `keytool`), declarative generator (NixOS/Chromium/shell), environment variable, native schedule, and `.NET 11 ProcessRunner` engines for [RevokeCNCerts](https://github.com/al0rid4l/RevokeCNCerts).

- Fully NativeAOT & full-trim compatible (`IsAotCompatible=true`, `IsTrimmable=true`).
- See the main [RevokeCNCerts README](https://github.com/al0rid4l/RevokeCNCerts#readme) for full documentation.
