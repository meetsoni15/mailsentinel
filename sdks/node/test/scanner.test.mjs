import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { Scanner, MailSentinelError, findLibrary } from "../src/index.mjs";

test("findLibrary resolves built shared library when present", () => {
  const resolved = findLibrary();
  assert.ok(resolved.length > 0);
  if (fs.existsSync(resolved)) {
    assert.match(resolved, /libmailsentinel|mailsentinel\.dll/);
  }
});

test("Scanner unwraps valid envelopes, handles errors, and supports close", () => {
  let freed = false;
  const mockBinding = {
    version: () => "0.1.0",
    newScanner: (cfg) => {
      const parsed = JSON.parse(cfg);
      assert.equal(parsed.timeout_ms, 3000);
      return 1;
    },
    freeScanner: () => {
      freed = true;
    },
    call1: (fn, _h, arg) => {
      if (fn === "ms_check_email" && arg === "bad") {
        return JSON.stringify({
          ok: false,
          error: { code: "INVALID_EMAIL", message: "invalid syntax" },
        });
      }
      return JSON.stringify({
        ok: true,
        data: { email: arg, syntax_valid: true, is_disposable: true },
      });
    },
    callDKIM: (_h, domain, selector) =>
      JSON.stringify({ ok: true, data: { domain, selector, valid: true } }),
  };

  const scanner = new Scanner({ timeout_ms: 3000 }, mockBinding);
  assert.equal(scanner.version(), "0.1.0");
  const ok = scanner.checkEmail("user@mailinator.com");
  assert.equal(ok.is_disposable, true);

  const dkim = scanner.checkDKIM("example.com", "s1");
  assert.equal(dkim.selector, "s1");

  assert.throws(
    () => scanner.checkEmail("bad"),
    (err) => err instanceof MailSentinelError && err.code === "INVALID_EMAIL"
  );

  scanner.close();
  assert.equal(freed, true);
});
