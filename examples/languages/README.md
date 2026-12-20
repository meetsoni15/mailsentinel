# Multi-Language Runnable Examples

Every SDK wraps `pkg/mailsentinel` in-process via `libmailsentinel` with zero database or web server required.

## Examples & Commands

| Language | Source | Run Command |
|---|---|---|
| **Go** | [`examples/basic/main.go`](../basic/main.go) | `go run ./examples/basic` |
| **Go (10k Benchmark)** | [`examples/benchmark/main.go`](../benchmark/main.go) | `go run ./examples/benchmark -count=10000` |
| **Python** | [`python_example.py`](python_example.py) | `PYTHONPATH=sdks/python python3 examples/languages/python_example.py` |
| **Node.js / TS** | [`node_example.mjs`](node_example.mjs) | `node examples/languages/node_example.mjs` *(after `npm install` in `sdks/node`)* |
| **Rust** | [`sdks/rust/examples/check_emails.rs`](../../sdks/rust/examples/check_emails.rs) | `cargo run --example check_emails --manifest-path sdks/rust/Cargo.toml` |
| **C** | [`sdks/c/example.c`](../../sdks/c/example.c) | `cc sdks/c/example.c -Isdks/c -Lbin -lmailsentinel -o bin/c-ex && ./bin/c-ex` |
| **C++17** | [`cpp_example.cpp`](cpp_example.cpp) | `c++ -std=c++17 examples/languages/cpp_example.cpp -Isdks/c -Lbin -lmailsentinel -o bin/cpp-ex && ./bin/cpp-ex` |
| **Ruby** | [`ruby_example.rb`](ruby_example.rb) | `ruby examples/languages/ruby_example.rb` |
| **Java** | [`java_example/Example.java`](java_example/Example.java) | `mvn -B -f sdks/java/pom.xml test-compile exec:java ...` |
| **C# / .NET** | [`dotnet_example/Program.cs`](dotnet_example/Program.cs) | `dotnet run` (referencing `sdks/dotnet/MailSentinel.csproj`) |
| **PHP** | [`php_example.php`](php_example.php) | `php examples/languages/php_example.php` *(with `ffi.enable=true`)* |

## Observed Sample Output (Python / Ruby / Rust / C++)

Executed against `bin/libmailsentinel.dylib` (`v0.1.1`) with local unreachable DNS stub (`127.0.0.1:1`):

```json
{"email": "alice.smith@acme.example.com", "syntax_valid": true, "disposable": false, "role_based": false, "free_provider": false, "plus_address": false, "homoglyphs": 0, "similar_domains": 0, "score": 100}
{"email": "temp@mailinator.com", "syntax_valid": true, "disposable": true, "role_based": false, "free_provider": false, "plus_address": false, "homoglyphs": 0, "similar_domains": 0, "score": 60}
{"email": "security@acme.example.com", "syntax_valid": true, "disposable": false, "role_based": true, "free_provider": false, "plus_address": false, "homoglyphs": 0, "similar_domains": 0, "score": 100}
{"email": "dev+ci@gmail.com", "syntax_valid": true, "disposable": false, "role_based": false, "free_provider": true, "plus_address": true, "homoglyphs": 0, "similar_domains": 0, "score": 100}
{"email": "billing@gmai1.com", "syntax_valid": true, "disposable": false, "role_based": true, "free_provider": false, "plus_address": false, "homoglyphs": 0, "similar_domains": 1, "score": 90}
{"email": "login@gma\u0456l.com", "syntax_valid": true, "disposable": false, "role_based": false, "free_provider": false, "plus_address": false, "homoglyphs": 1, "similar_domains": 0, "score": 75}
{"email": "invalid-email", "syntax_valid": false, "disposable": false, "role_based": false, "free_provider": false, "plus_address": false, "homoglyphs": 0, "similar_domains": 0, "score": 0}
```
