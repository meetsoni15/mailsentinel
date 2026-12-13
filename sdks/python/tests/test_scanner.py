import unittest

from mailsentinel import MailSentinelError, Scanner


class ScannerTest(unittest.TestCase):
    def test_offline_email_checks_and_lifecycle(self) -> None:
        with Scanner(timeout_ms=1000, dns_resolver="127.0.0.1:1", dnsbl_zones=[]) as s:
            self.assertTrue(len(s.version()) > 0)

            res = s.check_email("alert@mailinator.com")
            self.assertTrue(res["syntax_valid"])
            self.assertTrue(res["is_disposable"])
            self.assertEqual(res["domain"], "mailinator.com")

            bad = s.check_email("invalid-email")
            self.assertFalse(bad["syntax_valid"])
            self.assertFalse(bad["valid"])

            role = s.check_email("admin@gmail.com")
            self.assertTrue(role["is_role_based"])
            self.assertTrue(role["is_free_provider"])

        with self.assertRaises(MailSentinelError) as ctx:
            s.check_email("hello@example.com")
        self.assertEqual(ctx.exception.code, "INVALID_HANDLE")


if __name__ == "__main__":
    unittest.main()
