# Derive Managed ca-bundle.pem From Signed Mozilla CCADB Base Roots

On a freshly installed Windows PC (the primary target scenario), `LocalMachine\Root` is lazily populated via Windows Update's `authroot.stl` and initially contains only a small fraction of public roots. Exporting `LocalMachine\Root` to build a managed `ca-bundle.pem` for Python/Node/Bun would break TLS connectivity to most legitimate websites. Instead, `CaBundleEngine` on Windows and macOS subtracts the active revocation set from a signed `base-roots.pem` (sourced from Mozilla CCADB) shipped and updated alongside the external `catalog/`.

## Considered Options

- **Exporting Windows `LocalMachine\Root`**: Fails on fresh Windows installs due to CTL lazy loading.
- **Running `certutil -generateSSTFromWU` at `apply` time**: Requires live network access to Microsoft Windows Update during `apply`, breaking offline fresh-PC execution.

## Consequences

- `CaBundleEngine` works 100% offline on fresh PCs across Windows and macOS.
- `base-roots.pem` must be refreshed periodically in catalog releases and covered by the same offline signature and checksum verification as `index.json`.
