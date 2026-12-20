# Release & Package Publishing Guide

MailSentinel uses [.github/workflows/release.yml](../.github/workflows/release.yml) to automate full platform releases from a single Git tag.

## 1. Zero-Config GitHub Release & GitHub Packages

Push any semantic version tag (`v*.*.*`):

```sh
git tag v0.1.0
git push origin v0.1.0
```

Using only the automatic `GITHUB_TOKEN` (no extra secrets required), GitHub Actions will:

1. Run `go test -race -count=1 ./...`.
2. Build cross-platform `mailsentinel`, `mailsentinel-api`, and `mailsentinel-worker` archives + `checksums.txt`.
3. Build and push multi-arch container images to `ghcr.io/meetsoni15/mailsentinel`.
4. Compile `libmailsentinel` (`linux-amd64`, `linux-arm64`, `darwin-arm64`, `windows-amd64`) and dynamically stamp the tag version into all SDK manifests.
5. Publish packages to **GitHub Packages**:
   - **Node.js / TypeScript**: `https://npm.pkg.github.com` (`@meetsoni15/mailsentinel`)
   - **Java**: `https://maven.pkg.github.com/meetsoni15/mailsentinel`
   - **Ruby**: `https://rubygems.pkg.github.com/meetsoni15`
   - **C# / .NET**: `https://nuget.pkg.github.com/meetsoni15/index.json`
6. Attach C/C++ shared library tarballs, Java `.jar` (with JNA native libs embedded), Ruby `.gem`, .NET `.nupkg`, Rust `.crate`, PHP `.tar.gz`, CLI/API/Worker archives, and `checksums.txt` directly to the **GitHub Release** (while Python publishes to PyPI and npm publishes to GitHub Packages / npmjs.org).
7. Make **Go** (`go get github.com/meetsoni15/mailsentinel/pkg/mailsentinel@v0.1.0`) and **Rust** (`git = "https://github.com/meetsoni15/mailsentinel", tag = "v0.1.0"`) available via Git tag.

## 2. Optional Public Registry Publishing

To also push packages to public third-party registries during tag releases, add any of these optional repository secrets in **GitHub → Settings → Secrets and variables → Actions** (missing secrets are skipped cleanly without failing the release):

| Registry | Secret Name | Package |
|---|---|---|
| PyPI | `PYPI_API_TOKEN` | `mailsentinel` |
| npmjs.com | `NPM_TOKEN` *(or OIDC Trusted Publishing)* | `@meetsoni15/mailsentinel` — `NPM_TOKEN` must be a **Granular Access Token with Bypass 2FA enabled**; or configure npm **Trusted Publisher** (`release.yml`) and remove `NPM_TOKEN` after initial publish |
| RubyGems.org | `RUBYGEMS_API_KEY` | `mailsentinel` |
| NuGet.org | `NUGET_API_KEY` | `MailSentinel` |
| crates.io | `CARGO_REGISTRY_TOKEN` | `mailsentinel` |
