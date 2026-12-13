# MailSentinel PHP SDK

PHP 8.1+ `ext-ffi` wrapper around `libmailsentinel`.

## Installation via Composer (Git VCS)

Add the repository to `composer.json`:

```json
{
  "repositories": [
    {
      "type": "vcs",
      "url": "https://github.com/meetsoni15/mailsentinel"
    }
  ],
  "require": {
    "meetsoni15/mailsentinel": "^0.1"
  }
}
```

Or use PSR-4 autoloading from `sdks/php/src/`. Ensure `libmailsentinel.so` / `.dylib` / `.dll` is available or set `MAILSENTINEL_LIB_PATH`.
