# Contributing to MailSentinel

Thank you for contributing to MailSentinel!

## Development Prerequisites

- **Go 1.26+** (`go.mod` targets `go 1.26.12`)
- **C compiler (`clang` / `gcc`)** for building/testing `cmd/cshared` (`libmailsentinel`)
- Optional runtimes for SDK tests: Python 3.9+, Node.js 22+, Ruby 3.0+, Rust (`cargo`), Java 17+, .NET 8+, PHP 8.1+

## Local Verification Workflow

Run before opening any pull request:

```sh
make fmt          # gofmt -w -s .
make vet          # go vet ./...
golangci-lint run ./...
make test-race    # go test -race -count=1 ./...
make test-sdks    # build libmailsentinel and run C/Python/Node/Ruby/Rust SDK tests
make build        # build cli, api, and worker binaries
```

## Coding & Security Guidelines

- Keep `pkg/mailsentinel` free of database, HTTP server, and CGO dependencies so pure-Go callers can import it cleanly.
- Never open SMTP connections to probe mailbox existence, brute-force DKIM selectors, or fabricate provider intelligence when an upstream data source is unavailable.
- Always run parameterized SQL queries (`pgx/v5`), enforce connect-time SSRF validation on outbound HTTP requests, and redact sensitive tokens/emails in structured logs.
- Every finding should record observable `Evidence`, `Confidence`, `Limitations`, and `Timestamp`.
