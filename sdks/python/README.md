# MailSentinel Python SDK

Zero-dependency standalone Python SDK powered in-process by `libmailsentinel` (`ctypes`).

## Installation

Install directly from GitHub:

```sh
pip install "git+https://github.com/meetsoni15/mailsentinel.git#subdirectory=sdks/python"
```

Or install prebuilt platform wheels attached to GitHub Releases:

```sh
pip install https://github.com/meetsoni15/mailsentinel/releases/download/v0.1.0/mailsentinel-0.1.0-py3-none-any.whl
```

If using a standalone native build, set `MAILSENTINEL_LIB_PATH=/path/to/libmailsentinel.so` (or `.dylib` / `.dll`), or pass `lib_path=...` to `Scanner(...)`.

## Usage

```python
from mailsentinel import Scanner

with Scanner(timeout_ms=5000, enable_rdap=True) as scanner:
    result = scanner.check_email("user@mailinator.com")
    print(result["syntax_valid"], result["is_disposable"], result["score"]["value"])
```
