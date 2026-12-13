import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);

export class MailSentinelError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "MailSentinelError";
    this.code = code;
  }
}

export function nativeFilename() {
  if (process.platform === "darwin") return "libmailsentinel.dylib";
  if (process.platform === "win32") return "mailsentinel.dll";
  return "libmailsentinel.so";
}

export function findLibrary(explicitPath) {
  if (explicitPath) return explicitPath;
  if (process.env.MAILSENTINEL_LIB_PATH) return process.env.MAILSENTINEL_LIB_PATH;

  const fname = nativeFilename();
  const plat = `${process.platform}-${os.arch()}`;
  const candidates = [
    path.resolve(__dirname, "..", "native", plat, fname),
    path.resolve(__dirname, "..", "native", fname),
    path.resolve(__dirname, "..", "..", "..", "bin", fname),
    path.resolve(process.cwd(), "bin", fname),
    `/usr/local/lib/${fname}`,
    `/usr/lib/${fname}`,
  ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return fname;
}

function loadKoffiBinding(libPath) {
  let koffi;
  try {
    koffi = require("koffi");
  } catch (err) {
    throw new MailSentinelError(
      "MISSING_FFI_DEPENDENCY",
      `koffi package is required to load libmailsentinel (${err.message}). Run npm install.`
    );
  }

  const lib = koffi.load(findLibrary(libPath));
  const msVersion = lib.func("void* ms_version()");
  const msFreeString = lib.func("void ms_free_string(void*)");
  const msScannerNew = lib.func("uint64 ms_scanner_new(const char*)");
  const msScannerFree = lib.func("void ms_scanner_free(uint64)");

  const oneArgFuncs = {};
  for (const name of [
    "ms_check_email",
    "ms_analyze_email",
    "ms_check_domain",
    "ms_analyze_domain",
    "ms_check_ip",
    "ms_check_spf",
    "ms_check_dmarc",
    "ms_check_mx",
    "ms_check_reputation",
  ]) {
    oneArgFuncs[name] = lib.func(`void* ${name}(uint64, const char*)`);
  }
  const msCheckDkim = lib.func("void* ms_check_dkim(uint64, const char*, const char*)");

  const readAndFree = (ptr) => {
    if (!ptr) return "";
    try {
      return koffi.decode(ptr, "string");
    } finally {
      msFreeString(ptr);
    }
  };

  return {
    version: () => readAndFree(msVersion()),
    newScanner: (cfgJson) => msScannerNew(cfgJson),
    freeScanner: (h) => msScannerFree(h),
    call1: (name, h, arg) => readAndFree(oneArgFuncs[name](h, arg)),
    callDKIM: (h, domain, selector) => readAndFree(msCheckDkim(h, domain, selector)),
  };
}

export class Scanner {
  constructor(config = {}, bindingOverride = null) {
    this._binding = bindingOverride || loadKoffiBinding(config.libPath);
    const { libPath: _ignored, ...wireConfig } = config;
    const handle = this._binding.newScanner(JSON.stringify(wireConfig));
    if (!handle || Number(handle) === 0) {
      throw new MailSentinelError("INIT_FAILED", "failed to initialize MailSentinel scanner");
    }
    this._handle = handle;
  }

  close() {
    if (this._handle) {
      this._binding.freeScanner(this._handle);
      this._handle = 0;
    }
  }

  [Symbol.dispose]() {
    this.close();
  }

  version() {
    return this._binding.version();
  }

  _invoke(fnName, arg) {
    const raw = this._binding.call1(fnName, this._handle, arg);
    return this._unwrap(raw, fnName);
  }

  _unwrap(raw, fnName) {
    if (!raw) {
      throw new MailSentinelError("EMPTY_RESPONSE", `${fnName} returned empty payload`);
    }
    const env = JSON.parse(raw);
    if (!env.ok) {
      const err = env.error || {};
      throw new MailSentinelError(err.code || "UNKNOWN_ERROR", err.message || "check failed");
    }
    return env.data;
  }

  checkEmail(email) {
    return this._invoke("ms_check_email", email);
  }

  analyzeEmail(email) {
    return this._invoke("ms_analyze_email", email);
  }

  checkDomain(domain) {
    return this._invoke("ms_check_domain", domain);
  }

  analyzeDomain(domain) {
    return this._invoke("ms_analyze_domain", domain);
  }

  checkIP(ip) {
    return this._invoke("ms_check_ip", ip);
  }

  checkSPF(domain) {
    return this._invoke("ms_check_spf", domain);
  }

  checkDKIM(domain, selector) {
    const raw = this._binding.callDKIM(this._handle, domain, selector);
    return this._unwrap(raw, "ms_check_dkim");
  }

  checkDMARC(domain) {
    return this._invoke("ms_check_dmarc", domain);
  }

  checkMX(domain) {
    return this._invoke("ms_check_mx", domain);
  }

  checkReputation(target) {
    return this._invoke("ms_check_reputation", target);
  }
}
