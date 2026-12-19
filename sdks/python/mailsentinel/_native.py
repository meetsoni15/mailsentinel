"""Low-level ctypes loader and FFI bridge for libmailsentinel."""

from __future__ import annotations

import ctypes
import json
import os
import platform
import sys
from pathlib import Path
from typing import Any, Optional


class MailSentinelError(RuntimeError):
    """Raised when libmailsentinel returns an error envelope or cannot be initialized."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


def _lib_filename() -> str:
    if sys.platform == "darwin":
        return "libmailsentinel.dylib"
    if sys.platform in ("win32", "cygwin"):
        return "mailsentinel.dll"
    return "libmailsentinel.so"


def find_library(explicit_path: Optional[str] = None) -> str:
    """Locate libmailsentinel shared library across explicit, package, and repo paths."""
    if sys.platform in ("emscripten", "wasi"):
        raise MailSentinelError(
            "UNSUPPORTED_PLATFORM",
            "libmailsentinel native C-shared library requires a host OS (Linux, macOS, or Windows) and cannot run inside a browser WebAssembly/Pyodide runtime.",
        )
    if explicit_path:
        return explicit_path
    env_path = os.environ.get("MAILSENTINEL_LIB_PATH")
    if env_path:
        return env_path

    fname = _lib_filename()
    pkg_dir = Path(__file__).resolve().parent
    arch = platform.machine().lower()
    if sys.platform.startswith("linux"):
        if arch == "amd64":
            arch = "x86_64"
        elif arch == "arm64":
            arch = "aarch64"
    elif sys.platform == "win32" and arch == "x86_64":
        arch = "amd64"
    plat = f"{sys.platform}-{arch}"

    candidates = [
        pkg_dir / "_native" / plat / fname,
        pkg_dir / "_native" / fname,
        pkg_dir / fname,
        pkg_dir.parent.parent.parent / "bin" / fname,
        Path.cwd() / "bin" / fname,
        Path("/usr/local/lib") / fname,
        Path("/usr/lib") / fname,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)

    # Fall back to OS dynamic loader search path
    return fname


class NativeBridge:
    """Thread-safe wrapper around libmailsentinel C exports."""

    def __init__(self, lib_path: Optional[str] = None) -> None:
        resolved = find_library(lib_path)
        self._lib = ctypes.CDLL(resolved)

        self._lib.ms_version.argtypes = []
        self._lib.ms_version.restype = ctypes.c_void_p

        self._lib.ms_free_string.argtypes = [ctypes.c_void_p]
        self._lib.ms_free_string.restype = None

        self._lib.ms_scanner_new.argtypes = [ctypes.c_char_p]
        self._lib.ms_scanner_new.restype = ctypes.c_uint64

        self._lib.ms_scanner_free.argtypes = [ctypes.c_uint64]
        self._lib.ms_scanner_free.restype = None

        for fn_name in (
            "ms_check_email",
            "ms_analyze_email",
            "ms_check_domain",
            "ms_analyze_domain",
            "ms_check_ip",
            "ms_check_spf",
            "ms_check_dmarc",
            "ms_check_mx",
            "ms_check_reputation",
        ):
            fn = getattr(self._lib, fn_name)
            fn.argtypes = [ctypes.c_uint64, ctypes.c_char_p]
            fn.restype = ctypes.c_void_p

        self._lib.ms_check_dkim.argtypes = [ctypes.c_uint64, ctypes.c_char_p, ctypes.c_char_p]
        self._lib.ms_check_dkim.restype = ctypes.c_void_p

    def _take_str(self, ptr: Optional[int]) -> str:
        if not ptr:
            return ""
        try:
            raw = ctypes.string_at(ptr)
            return raw.decode("utf-8")
        finally:
            self._lib.ms_free_string(ptr)

    def version(self) -> str:
        return self._take_str(self._lib.ms_version())

    def new_scanner(self, config: Optional[dict[str, Any]] = None) -> int:
        payload = json.dumps(config or {}).encode("utf-8")
        handle = int(self._lib.ms_scanner_new(payload))
        if handle == 0:
            raise MailSentinelError("INIT_FAILED", "failed to initialize MailSentinel scanner")
        return handle

    def free_scanner(self, handle: int) -> None:
        if handle:
            self._lib.ms_scanner_free(handle)

    def call(self, fn_name: str, handle: int, *args: str) -> dict[str, Any]:
        fn = getattr(self._lib, fn_name)
        encoded = [a.encode("utf-8") for a in args]
        ptr = fn(handle, *encoded)
        raw = self._take_str(ptr)
        if not raw:
            raise MailSentinelError("EMPTY_RESPONSE", f"{fn_name} returned empty payload")
        envelope = json.loads(raw)
        if not envelope.get("ok"):
            err = envelope.get("error") or {}
            raise MailSentinelError(
                err.get("code", "UNKNOWN_ERROR"),
                err.get("message", "check failed"),
            )
        return envelope.get("data", {})
