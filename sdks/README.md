# Multi-Language SDKs (`sdks/`)

MailSentinel exposes its standalone Go engine (`pkg/mailsentinel`) in-process across languages via a C-shared ABI (`cmd/cshared` -> `libmailsentinel.so` / `libmailsentinel.dylib` / `mailsentinel.dll`), with zero database or web server required.

## Available SDKs & GitHub Distribution

| Language | Directory | Installation / GitHub Target | Native Runtime Binding |
|---|---|---|---|
| **Go** | `pkg/mailsentinel` | `go get github.com/meetsoni15/mailsentinel/pkg/mailsentinel` | Native Go |
| **C / C++** | [c/](c/README.md) | GitHub Releases (`libmailsentinel_*` tarballs + `mailsentinel.h` / `mailsentinel.hpp`) | Direct C ABI |
| **Python** | [python/](python/README.md) | PyPI (`pip install mailsentinel`) | Stdlib `ctypes` |
| **Node.js / TS** | [node/](node/README.md) | npm / GitHub Packages (`npm install @meetsoni15/mailsentinel`) | `koffi` C-FFI |
| **Rust** | [rust/](rust/README.md) | GitHub Releases (`.crate`) & `Cargo.toml` git dependency | `extern "C"` |
| **Java** | [java/](java/README.md) | GitHub Releases (`.jar` with bundled native libs) & GitHub Packages Maven | JNA |
| **Ruby** | [ruby/](ruby/README.md) | GitHub Releases (`.gem` with bundled native libs) & GitHub Packages | Stdlib `Fiddle` |
| **C# / .NET** | [dotnet/](dotnet/README.md) | GitHub Releases (`.nupkg` with bundled RID libs) & GitHub Packages | `NativeLibrary` P/Invoke |
| **PHP** | [php/](php/README.md) | GitHub Releases (`mailsentinel-php_*.tar.gz` with bundled native libs) | `ext-ffi` |

## Releasing Packages to GitHub

Pushing a semantic version tag (`git tag v0.1.2 && git push origin v0.1.2`) triggers [.github/workflows/release.yml](../.github/workflows/release.yml), which compiles `libmailsentinel` natively on Linux (`amd64`/`arm64`), macOS (`arm64`), and Windows (`amd64`), bundles the binaries into each language package, publishes Python to PyPI and Node.js to npm/GitHub Packages, publishes Maven/RubyGems/NuGet to GitHub Packages, and attaches Java `.jar`, Ruby `.gem`, .NET `.nupkg`, Rust `.crate`, PHP `.tar.gz`, C/C++ tarballs, and server/CLI archives directly to a single **GitHub Release**.

## Building & Testing Locally

```sh
make build-cshared
make test-sdks
```
