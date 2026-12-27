# Installation Guide

MailSentinel can be installed as a Go library, a standalone CLI, a containerized SaaS stack, or an in-process SDK for Python, Node.js/TypeScript, Rust, C/C++, Java, Ruby, C#/.NET, and PHP.

## 1. Standalone CLI & Server Binaries

Download prebuilt archives from the [latest GitHub Release](https://github.com/meetsoni15/mailsentinel/releases/latest) (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`) and verify against `checksums.txt`:

```sh
curl -sSLO https://github.com/meetsoni15/mailsentinel/releases/download/v0.1.3/mailsentinel_v0.1.3_linux_amd64.tar.gz
curl -sSLO https://github.com/meetsoni15/mailsentinel/releases/download/v0.1.3/checksums.txt
sha256sum --ignore-missing -c checksums.txt
tar -xzf mailsentinel_v0.1.3_linux_amd64.tar.gz
sudo mv mailsentinel_v0.1.3_linux_amd64/mailsentinel* /usr/local/bin/
```

Or build from source with Go 1.26+:

```sh
git clone https://github.com/meetsoni15/mailsentinel.git
cd mailsentinel
make build   # outputs bin/mailsentinel, bin/mailsentinel-api, bin/mailsentinel-worker
```

## 2. Multi-Language In-Process SDKs

| Language | Package / Download Command | Source |
|---|---|---|
| **Go** | `go get github.com/meetsoni15/mailsentinel/pkg/mailsentinel@v0.1.3` | Pure Go |
| **Python** | `pip install mailsentinel` | [PyPI](https://pypi.org/project/mailsentinel/) |
| **Node.js / TS** | `npm install @meetsoni15/mailsentinel` | [npm](https://www.npmjs.com/package/@meetsoni15/mailsentinel) & GitHub Packages |
| **Java** | Download `mailsentinel-0.1.3.jar` from [Releases](https://github.com/meetsoni15/mailsentinel/releases) (JNA native libs embedded) or use GitHub Packages Maven | [sdks/java](../sdks/java/README.md) |
| **C / C++** | Download `libmailsentinel_v0.1.3_<platform>.tar.gz` from [Releases](https://github.com/meetsoni15/mailsentinel/releases) | [sdks/c](../sdks/c/README.md) |
| **Ruby** | Download `mailsentinel-0.1.3.gem` from [Releases](https://github.com/meetsoni15/mailsentinel/releases) or use GitHub Packages | [sdks/ruby](../sdks/ruby/README.md) |
| **C# / .NET** | Download `MailSentinel.0.1.3.nupkg` from [Releases](https://github.com/meetsoni15/mailsentinel/releases) or use GitHub Packages | [sdks/dotnet](../sdks/dotnet/README.md) |
| **Rust** | `mailsentinel = { git = "https://github.com/meetsoni15/mailsentinel", tag = "v0.1.3" }` or `.crate` from Releases | [sdks/rust](../sdks/rust/README.md) |
| **PHP** | Download `mailsentinel-php_v0.1.3.tar.gz` from [Releases](https://github.com/meetsoni15/mailsentinel/releases) | [sdks/php](../sdks/php/README.md) |

## 3. Docker Container Image

```sh
docker pull ghcr.io/meetsoni15/mailsentinel:v0.1.3
```
