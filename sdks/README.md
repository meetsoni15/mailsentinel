# Multi-Language SDKs (`sdks/`)

MailSentinel exposes its standalone Go engine (`pkg/mailsentinel`) in-process across languages via a C-shared ABI (`cmd/cshared` -> `libmailsentinel.so` / `libmailsentinel.dylib` / `mailsentinel.dll`), with zero database or web server required.

## Available SDKs & GitHub Distribution

| Language | Directory | Installation / GitHub Target | Native Runtime Binding |
|---|---|---|---|
| **Go** | `pkg/mailsentinel` | `go get github.com/meetsoni15/mailsentinel/pkg/mailsentinel` | Native Go |
| **C / C++** | [c/](c/README.md) | GitHub Releases (`libmailsentinel_*` tarballs + `mailsentinel.h` / `mailsentinel.hpp`) | Direct C ABI |
| **Python** | [python/](python/README.md) | `pip install "git+https://github.com/meetsoni15/mailsentinel.git#subdirectory=sdks/python"` or Release `.whl` | Stdlib `ctypes` |
| **Node.js / TS** | [node/](node/README.md) | GitHub Packages (`https://npm.pkg.github.com` -> `@meetsoni15/mailsentinel`) | `koffi` C-FFI |
| **Rust** | [rust/](rust/README.md) | `Cargo.toml` git dependency (`github.com/meetsoni15/mailsentinel`) | `extern "C"` |
| **Java** | [java/](java/README.md) | GitHub Packages Maven (`https://maven.pkg.github.com/meetsoni15/mailsentinel`) | JNA |
| **Ruby** | [ruby/](ruby/README.md) | GitHub Packages RubyGems (`https://rubygems.pkg.github.com/meetsoni15`) | Stdlib `Fiddle` |
| **C# / .NET** | [dotnet/](dotnet/README.md) | GitHub Packages NuGet (`https://nuget.pkg.github.com/meetsoni15/index.json`) | `NativeLibrary` P/Invoke |
| **PHP** | [php/](php/README.md) | Composer VCS (`meetsoni15/mailsentinel`) | `ext-ffi` |

## Releasing Packages to GitHub

Pushing a semantic version tag (`git tag v0.1.0 && git push origin v0.1.0`) triggers [.github/workflows/release.yml](../.github/workflows/release.yml), which compiles `libmailsentinel` natively on Linux (`amd64`/`arm64`), macOS (`arm64`), and Windows (`amd64`), bundles the binaries into each language package, publishes npm/Maven/RubyGems/NuGet to **GitHub Packages** (plus optional public registries when tokens are set), and attaches C/C++ tarballs + Python wheels + server/CLI archives to a single **GitHub Release**.

## Building & Testing Locally

```sh
make build-cshared
make test-sdks
```
