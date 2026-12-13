import io
import os
from types import SimpleNamespace
import unittest
from contextlib import redirect_stdout
from unittest.mock import MagicMock

import oci

from scroll import (
    DEFAULT_CASCADE_TIERS,
    attempt_cascade_launch,
    compute_effective_hours,
    format_specs_summary,
    parse_capacity_report,
    register_secret,
    resolve_tiers,
    sanitize_text,
    select_launch_candidates,
    short_ad_name,
)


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

    def test_parse_capacity_report_order_independent(self):
        reversed_avail = [
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=1.0, memory_in_gbs=6.0),
                availability_status="AVAILABLE",
            ),
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=2.0, memory_in_gbs=12.0),
                availability_status="OUT_OF_HOST_CAPACITY",
            ),
        ]
        parsed = parse_capacity_report(reversed_avail, DEFAULT_CASCADE_TIERS)
        self.assertEqual(parsed, {"2c-12g": "OUT_OF_HOST_CAPACITY", "1c-6g": "AVAILABLE"})

        partial = [reversed_avail[0]]
        parsed_partial = parse_capacity_report(partial, DEFAULT_CASCADE_TIERS)
        self.assertEqual(parsed_partial, {"2c-12g": "UNKNOWN", "1c-6g": "AVAILABLE"})

    def test_select_launch_candidates_priority_and_unsupported(self):
        cands, unsup = select_launch_candidates(
            {"2c-12g": "AVAILABLE", "1c-6g": "AVAILABLE"}, DEFAULT_CASCADE_TIERS
        )
        self.assertEqual([t.name for t in cands], ["2c-12g", "1c-6g"])
        self.assertFalse(unsup)

        cands, unsup = select_launch_candidates(
            {"2c-12g": "OUT_OF_HOST_CAPACITY", "1c-6g": "AVAILABLE"}, DEFAULT_CASCADE_TIERS
        )
        self.assertEqual([t.name for t in cands], ["1c-6g"])
        self.assertFalse(unsup)

        cands, unsup = select_launch_candidates(
            {"2c-12g": "OUT_OF_HOST_CAPACITY", "1c-6g": "OUT_OF_HOST_CAPACITY"},
            DEFAULT_CASCADE_TIERS,
        )
        self.assertEqual(cands, [])
        self.assertFalse(unsup)

        cands, unsup = select_launch_candidates(
            {"2c-12g": "HARDWARE_NOT_SUPPORTED", "1c-6g": "HARDWARE_NOT_SUPPORTED"},
            DEFAULT_CASCADE_TIERS,
        )
        self.assertEqual(cands, [])
        self.assertTrue(unsup)

        cands, unsup = select_launch_candidates(
            {"2c-12g": "HARDWARE_NOT_SUPPORTED", "1c-6g": "OUT_OF_HOST_CAPACITY"},
            DEFAULT_CASCADE_TIERS,
        )
        self.assertEqual(cands, [])
        self.assertFalse(unsup)

    def test_attempt_cascade_launch_fallback_on_oohc(self):
        client = MagicMock()
        oohc = oci.exceptions.ServiceError(500, "InternalError", {}, "Out of host capacity.")
        created_inst = SimpleNamespace(id="ocid1.instance.oc1.iad.fake123", availability_domain="boCG:US-ASHBURN-AD-2")
        client.launch_instance.side_effect = [oohc, SimpleNamespace(data=created_inst)]

        created, winner, last_exc = attempt_cascade_launch(
            compute_client=client,
            compartment_id="ocid1.tenancy.oc1..fake",
            ad_name="boCG:US-ASHBURN-AD-2",
            ad_short="AD-2",
            image_id="ocid1.image.oc1.iad.fake",
            subnet_id="ocid1.subnet.oc1.iad.fake",
            ssh_pub_key="ssh-ed25519 AAAA",
            candidates=list(DEFAULT_CASCADE_TIERS),
            attempts=1,
        )
        self.assertIs(created, created_inst)
        self.assertIsNotNone(winner)
        self.assertEqual(winner.name, "1c-6g")
        self.assertIsNone(last_exc)
        self.assertEqual(client.launch_instance.call_count, 2)

        first_det = client.launch_instance.call_args_list[0].args[0]
        second_det = client.launch_instance.call_args_list[1].args[0]
        self.assertEqual(first_det.shape_config.ocpus, 2.0)
        self.assertEqual(first_det.source_details.boot_volume_size_in_gbs, 200)
        self.assertEqual(second_det.shape_config.ocpus, 1.0)
        self.assertEqual(second_det.shape_config.memory_in_gbs, 6.0)
        self.assertEqual(second_det.source_details.boot_volume_size_in_gbs, 100)
        self.assertIsNone(second_det.is_pv_encryption_in_transit_enabled)

    def test_attempt_cascade_launch_stops_immediately_on_429(self):
        client = MagicMock()
        err_429 = oci.exceptions.ServiceError(429, "TooManyRequests", {}, "Too many requests.")
        client.launch_instance.side_effect = err_429

        with self.assertRaises(oci.exceptions.ServiceError) as ctx:
            attempt_cascade_launch(
                compute_client=client,
                compartment_id="ocid1.tenancy.oc1..fake",
                ad_name="boCG:US-ASHBURN-AD-1",
                ad_short="AD-1",
                image_id="ocid1.image.oc1.iad.fake",
                subnet_id="ocid1.subnet.oc1.iad.fake",
                ssh_pub_key="ssh-ed25519 AAAA",
                candidates=list(DEFAULT_CASCADE_TIERS),
                attempts=2,
            )
        self.assertEqual(ctx.exception.status, 429)
        self.assertEqual(client.launch_instance.call_count, 1)

    def test_attempt_cascade_launch_fallback_on_limit_exceeded(self):
        client = MagicMock()
        limit_err = oci.exceptions.ServiceError(400, "LimitExceeded", {}, "Boot volume size limit exceeded.")
        created_inst = SimpleNamespace(id="ocid1.instance.oc1.iad.fake456", availability_domain="boCG:US-ASHBURN-AD-3")
        client.list_instances.return_value = SimpleNamespace(data=[])
        client.launch_instance.side_effect = [limit_err, SimpleNamespace(data=created_inst)]

        created, winner, last_exc = attempt_cascade_launch(
            compute_client=client,
            compartment_id="ocid1.tenancy.oc1..fake",
            ad_name="boCG:US-ASHBURN-AD-3",
            ad_short="AD-3",
            image_id="ocid1.image.oc1.iad.fake",
            subnet_id="ocid1.subnet.oc1.iad.fake",
            ssh_pub_key="ssh-ed25519 AAAA",
            candidates=list(DEFAULT_CASCADE_TIERS),
            attempts=3,
        )
        self.assertIs(created, created_inst)
        self.assertIsNotNone(winner)
        self.assertEqual(winner.name, "1c-6g")
        self.assertIsNone(last_exc)
        self.assertEqual(client.launch_instance.call_count, 2)
        second_det = client.launch_instance.call_args_list[1].args[0]
        self.assertEqual(second_det.source_details.boot_volume_size_in_gbs, 100)

    def test_resolve_tiers_modes(self):
        self.assertEqual([t.name for t in resolve_tiers("cascade")], ["2c-12g", "1c-6g"])
        self.assertEqual([t.name for t in resolve_tiers("primary-only")], ["2c-12g"])
        self.assertEqual([t.name for t in resolve_tiers("fallback-only")], ["1c-6g"])
        with self.assertRaises(ValueError):
            resolve_tiers("invalid-mode")

    def test_format_specs_summary_under_worker_limit(self):
        cascade_str = format_specs_summary(DEFAULT_CASCADE_TIERS)
        self.assertEqual(cascade_str, "Cascada: 2c/12GB (200GB) -> 1c/6GB (100GB) | Ubuntu 24.04 ARM")
        self.assertLessEqual(len(cascade_str), 120)
        winner_str = format_specs_summary(DEFAULT_CASCADE_TIERS, winner=DEFAULT_CASCADE_TIERS[1])
        self.assertEqual(winner_str, "1 OCPU / 6 GB RAM / 100 GB SSD / Ubuntu 24.04 ARM64")
        self.assertLessEqual(len(winner_str), 120)


if __name__ == "__main__":
    unittest.main()
