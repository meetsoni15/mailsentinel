# MailSentinel C / C++ SDK

In-process bindings for `libmailsentinel` (`libmailsentinel.so` / `libmailsentinel.dylib` / `mailsentinel.dll`).

## Build the Shared Library

From repository root:

```sh
go build -buildmode=c-shared -o bin/libmailsentinel.dylib ./cmd/cshared   # macOS
go build -buildmode=c-shared -o bin/libmailsentinel.so ./cmd/cshared      # Linux
```

Or download prebuilt archives (`libmailsentinel-<version>-<os>-<arch>.tar.gz`) from GitHub Releases.

## Compile & Run C Example

```sh
cc sdks/c/example.c -Isdks/c -Lbin -lmailsentinel -Wl,-rpath,@executable_path/../bin -o bin/c-example
./bin/c-example
```
