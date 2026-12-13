"""MailSentinel standalone Python SDK."""

from __future__ import annotations

from typing import Any, Optional

from ._native import MailSentinelError, NativeBridge

__all__ = ["Scanner", "MailSentinelError"]


class Scanner:
    """In-process MailSentinel scanner backed by libmailsentinel.

    Use as a context manager (`with Scanner() as scanner:`) or call `.close()` explicitly.
    """

    def __init__(
        self,
        *,
        timeout_ms: int = 10000,
        concurrency: int = 10,
        dns_resolver: Optional[str] = None,
        enable_dnssec: Optional[bool] = None,
        enable_rdap: bool = False,
        enable_reputation: bool = False,
        extra_disposable: Optional[list[str]] = None,
        dnsbl_zones: Optional[list[dict[str, str]]] = None,
        lib_path: Optional[str] = None,
    ) -> None:
        self._bridge = NativeBridge(lib_path=lib_path)
        cfg: dict[str, Any] = {
            "timeout_ms": timeout_ms,
            "concurrency": concurrency,
            "enable_rdap": enable_rdap,
            "enable_reputation": enable_reputation,
        }
        if dns_resolver:
            cfg["dns_resolver"] = dns_resolver
        if enable_dnssec is not None:
            cfg["enable_dnssec"] = enable_dnssec
        if extra_disposable:
            cfg["extra_disposable"] = extra_disposable
        if dnsbl_zones is not None:
            cfg["dnsbl_zones"] = dnsbl_zones

        self._handle: int = self._bridge.new_scanner(cfg)

    def __enter__(self) -> "Scanner":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        if getattr(self, "_handle", 0):
            self._bridge.free_scanner(self._handle)
            self._handle = 0

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def version(self) -> str:
        return self._bridge.version()

    def check_email(self, email: str) -> dict[str, Any]:
        return self._bridge.call("ms_check_email", self._handle, email)

    def analyze_email(self, email: str) -> dict[str, Any]:
        return self._bridge.call("ms_analyze_email", self._handle, email)

    def check_domain(self, domain: str) -> dict[str, Any]:
        return self._bridge.call("ms_check_domain", self._handle, domain)

    def analyze_domain(self, domain: str) -> dict[str, Any]:
        return self._bridge.call("ms_analyze_domain", self._handle, domain)

    def check_ip(self, ip: str) -> dict[str, Any]:
        return self._bridge.call("ms_check_ip", self._handle, ip)

    def check_spf(self, domain: str) -> dict[str, Any]:
        return self._bridge.call("ms_check_spf", self._handle, domain)

    def check_dkim(self, domain: str, selector: str) -> dict[str, Any]:
        return self._bridge.call("ms_check_dkim", self._handle, domain, selector)

    def check_dmarc(self, domain: str) -> dict[str, Any]:
        return self._bridge.call("ms_check_dmarc", self._handle, domain)

    def check_mx(self, domain: str) -> dict[str, Any]:
        return self._bridge.call("ms_check_mx", self._handle, domain)

    def check_reputation(self, target: str) -> dict[str, Any]:
        return self._bridge.call("ms_check_reputation", self._handle, target)
