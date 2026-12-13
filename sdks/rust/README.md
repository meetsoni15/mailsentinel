# MailSentinel Rust SDK

Zero-dependency Rust crate wrapping `libmailsentinel`.

## Installation via Git

Add to `Cargo.toml`:

```toml
[dependencies]
mailsentinel = { git = "https://github.com/meetsoni15/mailsentinel", branch = "dev" }
```

Ensure `libmailsentinel` (`libmailsentinel.so` / `libmailsentinel.dylib` / `mailsentinel.dll`) is in `MAILSENTINEL_LIB_DIR` or your system library path.

## Usage

```rust
use mailsentinel::Scanner;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let scanner = Scanner::new(r#"{"timeout_ms":5000}"#)?;
    let result_json = scanner.check_email("user@mailinator.com")?;
    println!("{result_json}");
    Ok(())
}
```
