"""Runnable MailSentinel Python example checking multiple email risk categories."""

import json
from mailsentinel import Scanner

TEST_EMAILS = [
    "alice.smith@acme.example.com",
    "temp@mailinator.com",
    "security@acme.example.com",
    "dev+ci@gmail.com",
    "billing@gmai1.com",
    "login@gmaіl.com",
    "invalid-email",
]

with Scanner(timeout_ms=1000, dns_resolver="127.0.0.1:1", dnsbl_zones=[]) as scanner:
    print(f"MailSentinel Python SDK v{scanner.version()}")
    for email in TEST_EMAILS:
        res = scanner.check_email(email)
        print(
            json.dumps(
                {
                    "email": res["email"],
                    "syntax_valid": res["syntax_valid"],
                    "disposable": res["is_disposable"],
                    "role_based": res["is_role_based"],
                    "free_provider": res["is_free_provider"],
                    "plus_address": res["has_plus_address"],
                    "homoglyphs": len(res.get("homoglyphs") or []),
                    "similar_domains": len(res.get("similar_domains") or []),
                    "score": res["score"]["value"],
                }
            )
        )
