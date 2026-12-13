# MailSentinel Node.js / TypeScript SDK

In-process Node.js & TypeScript SDK powered by `libmailsentinel` (`koffi` C-FFI).

## Installation from GitHub Packages

Add `.npmrc` in your project:

```ini
@meetsoni15:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}
```

Then install:

```sh
npm install @meetsoni15/mailsentinel
```

## Usage

```js
import { Scanner } from "@meetsoni15/mailsentinel";

const scanner = new Scanner({ timeout_ms: 5000, enable_rdap: true });
try {
  const res = scanner.checkEmail("hello@mailinator.com");
  console.log(res.syntax_valid, res.is_disposable, res.score.value);
} finally {
  scanner.close();
}
```
