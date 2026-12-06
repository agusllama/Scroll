import io
import os
import unittest
from contextlib import redirect_stdout
from scroll import compute_effective_hours, register_secret, sanitize_text, short_ad_name


class TestScrollSecurityAndLogic(unittest.TestCase):
    def test_sanitize_redacts_all_sensitive_patterns(self):
        sample = (
            "Error for user ocid1.user.oc1..aaaaaaaa1234567890abcdef "
            "ip 150.136.42.99 ipv6 2001:db8::1 "
            "fp f7:da:83:d9:e2:85:ff:2d:56:87:c1:f5:35:8c:13:7e "
            "ssh ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJqyLJjG1QJnZzNrrqeuVcqVTXOZZ3i5P7ojfvODbU84 user@host "
            "url https://discord.com/api/webhooks/12345/secret-token "
            "email test@example.com\n"
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----"
        )
        cleaned = sanitize_text(sample)
        self.assertNotIn("ocid1.user", cleaned)
        self.assertNotIn("150.136.42.99", cleaned)
        self.assertNotIn("2001:db8::1", cleaned)
        self.assertNotIn("f7:da:83", cleaned)
        self.assertNotIn("AAAAC3Nza", cleaned)
        self.assertNotIn("discord.com", cleaned)
        self.assertNotIn("test@example.com", cleaned)
        self.assertNotIn("BEGIN PRIVATE KEY", cleaned)
        self.assertNotIn("MIIEvQIBADAN", cleaned)

    def test_dynamic_secret_redaction(self):
        register_secret("super-secret-value-123")
        self.assertEqual(sanitize_text("leaked super-secret-value-123 here"), "leaked [REDACTED] here")

    def test_effective_hours_respects_bundle_and_5_5_cap(self):
        self.assertAlmostEqual(compute_effective_hours({"hours": 12}), 5.5)
        self.assertAlmostEqual(compute_effective_hours({"hours": 3}), 3.0)
        self.assertAlmostEqual(compute_effective_hours({"hours": 12}, cli_max_hours=2.5), 2.5)
        self.assertAlmostEqual(compute_effective_hours({"hours": 4}, cli_max_hours=5.5), 4.0)
        self.assertAlmostEqual(compute_effective_hours({}), 5.5)

    def test_short_ad_name(self):
        self.assertEqual(short_ad_name("boCG:US-ASHBURN-AD-2"), "AD-2")
        self.assertEqual(short_ad_name("xxxx:eu-frankfurt-1-ad-1"), "AD-1")

    def test_multiline_pem_masking_never_emits_unmasked_lines(self):
        prev = os.environ.get("GITHUB_ACTIONS")
        os.environ["GITHUB_ACTIONS"] = "true"
        buf = io.StringIO()
        try:
            with redirect_stdout(buf):
                register_secret("-----BEGIN PRIVATE KEY-----\nLINE_TWO_SECRET_ABC\nLINE_THREE_SECRET_XYZ\n-----END PRIVATE KEY-----\n")
        finally:
            if prev is None:
                os.environ.pop("GITHUB_ACTIONS", None)
            else:
                os.environ["GITHUB_ACTIONS"] = prev
        lines = buf.getvalue().splitlines()
        self.assertEqual(len(lines), 4)
        for line in lines:
            self.assertTrue(line.startswith("::add-mask::"), f"Unmasked line emitted: {line}")


if __name__ == "__main__":
    unittest.main()
