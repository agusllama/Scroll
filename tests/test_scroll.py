from datetime import datetime, timezone
import base64
import io
import json
import os
from types import SimpleNamespace
import unittest
from contextlib import redirect_stdout
from unittest.mock import MagicMock, patch

import oci

import scroll
from scroll import (
    BASE_WAIT_SECONDS,
    DEFAULT_CASCADE_TIERS,
    DIRECT_PROBE_429_COOLDOWN_SECONDS,
    DIRECT_PROBE_AD_COOLDOWN_SECONDS,
    DIRECT_PROBE_INITIAL_WARMUP_SECONDS,
    DIRECT_PROBE_MIN_GLOBAL_GAP_SECONDS,
    INITIAL_RATE_LIMIT_WAIT_SECONDS,
    MAX_ADAPTIVE_WAIT_SECONDS,
    MAX_RATE_LIMIT_WAIT_SECONDS,
    MIN_WAIT_SECONDS,
    PACE_RECOVERY_STREAK,
    STATUS_PUBLISH_INTERVAL_SECONDS,
    apply_rate_limit_backoff,
    attempt_cascade_launch,
    compute_effective_hours,
    compute_sleep_seconds,
    discover_ubuntu_arm_image,
    find_existing_arm_instance,
    format_specs_summary,
    is_capacity_error,
    is_limit_error,
    is_rate_limit_error,
    maybe_recover_pace,
    parse_capacity_report,
    register_secret,
    resolve_strategy,
    resolve_tiers,
    sanitize_text,
    select_direct_probe_tiers,
    select_launch_candidates,
    short_ad_name,
    should_run_direct_probe,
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
        self.assertEqual(
            parsed,
            {"2c-12g": "OUT_OF_HOST_CAPACITY", "1c-6g": "AVAILABLE", "1c-4g": "UNKNOWN"},
        )

        partial = [reversed_avail[0]]
        parsed_partial = parse_capacity_report(partial, DEFAULT_CASCADE_TIERS)
        self.assertEqual(
            parsed_partial,
            {"2c-12g": "UNKNOWN", "1c-6g": "AVAILABLE", "1c-4g": "UNKNOWN"},
        )

    def test_parse_capacity_report_priority_and_invalid_entries(self):
        rows = [
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=2.0, memory_in_gbs=12.0),
                availability_status="AVAILABLE",
            ),
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=2.0, memory_in_gbs=12.0),
                availability_status="OUT_OF_HOST_CAPACITY",
            ),
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=1.0, memory_in_gbs=6.0),
                availability_status="OUT_OF_HOST_CAPACITY",
            ),
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=1.0, memory_in_gbs=6.0),
                availability_status="UNKNOWN_ENUM_VALUE",
            ),
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=1.0, memory_in_gbs=4.0),
                availability_status=None,
            ),
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=1.0, memory_in_gbs=4.0),
                availability_status="HARDWARE_NOT_SUPPORTED",
            ),
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=None, memory_in_gbs=4.0),
                availability_status="AVAILABLE",
            ),
            SimpleNamespace(instance_shape_config=None, availability_status="AVAILABLE"),
        ]
        parsed = parse_capacity_report(rows, DEFAULT_CASCADE_TIERS)
        self.assertEqual(
            parsed,
            {"2c-12g": "AVAILABLE", "1c-6g": "UNKNOWN", "1c-4g": "UNKNOWN"},
        )

    def test_select_launch_candidates_priority_and_unsupported(self):
        cands, unsup = select_launch_candidates(
            {"2c-12g": "AVAILABLE", "1c-6g": "AVAILABLE", "1c-4g": "AVAILABLE"},
            DEFAULT_CASCADE_TIERS,
        )
        self.assertEqual([t.name for t in cands], ["2c-12g", "1c-6g", "1c-4g"])
        self.assertFalse(unsup)

        cands, unsup = select_launch_candidates(
            {"2c-12g": "OUT_OF_HOST_CAPACITY", "1c-6g": "AVAILABLE", "1c-4g": "OUT_OF_HOST_CAPACITY"},
            DEFAULT_CASCADE_TIERS,
        )
        self.assertEqual([t.name for t in cands], ["1c-6g"])
        self.assertFalse(unsup)

        cands, unsup = select_launch_candidates(
            {
                "2c-12g": "OUT_OF_HOST_CAPACITY",
                "1c-6g": "OUT_OF_HOST_CAPACITY",
                "1c-4g": "OUT_OF_HOST_CAPACITY",
            },
            DEFAULT_CASCADE_TIERS,
        )
        self.assertEqual(cands, [])
        self.assertFalse(unsup)

        cands, unsup = select_launch_candidates(
            {
                "2c-12g": "HARDWARE_NOT_SUPPORTED",
                "1c-6g": "HARDWARE_NOT_SUPPORTED",
                "1c-4g": "HARDWARE_NOT_SUPPORTED",
            },
            DEFAULT_CASCADE_TIERS,
        )
        self.assertEqual(cands, [])
        self.assertTrue(unsup)

        cands, unsup = select_launch_candidates(
            {
                "2c-12g": "HARDWARE_NOT_SUPPORTED",
                "1c-6g": "OUT_OF_HOST_CAPACITY",
                "1c-4g": "OUT_OF_HOST_CAPACITY",
            },
            DEFAULT_CASCADE_TIERS,
        )
        self.assertEqual(cands, [])
        self.assertFalse(unsup)

    def test_error_classifiers(self):
        self.assertTrue(
            is_capacity_error(oci.exceptions.ServiceError(500, "OutOfHostCapacity", {}, ""))
        )
        self.assertTrue(
            is_capacity_error(oci.exceptions.ServiceError(500, "InternalError", {}, "Out of capacity."))
        )
        self.assertFalse(
            is_capacity_error(oci.exceptions.ServiceError(400, "InvalidParameter", {}, "bad param"))
        )

        self.assertTrue(
            is_rate_limit_error(oci.exceptions.ServiceError(429, "Other", {}, ""))
        )
        self.assertTrue(
            is_rate_limit_error(oci.exceptions.ServiceError(500, "TooManyRequests", {}, ""))
        )
        self.assertTrue(
            is_rate_limit_error(oci.exceptions.ServiceError(500, "Error", {}, "Too many requests sent"))
        )
        self.assertFalse(
            is_rate_limit_error(oci.exceptions.ServiceError(500, "InternalError", {}, "Out of host capacity."))
        )

        self.assertTrue(
            is_limit_error(oci.exceptions.ServiceError(400, "LimitExceeded", {}, "limit"))
        )
        self.assertTrue(
            is_limit_error(oci.exceptions.ServiceError(400, "QuotaExceeded", {}, "quota"))
        )
        self.assertFalse(
            is_limit_error(oci.exceptions.ServiceError(400, "InvalidParameter", {}, "limit"))
        )

    def test_compute_sleep_seconds_avoids_top_of_hour(self):
        fake_rng = MagicMock()
        fake_rng.randint.side_effect = [0, 5]
        # 23:59:50 + 12s -> 00:00:02 -> pushed past :00:45 + 5 = :00:50 (+48s => 60s)
        now_near = datetime(2026, 12, 27, 23, 59, 50, tzinfo=timezone.utc)
        wait_avoided = compute_sleep_seconds(12, now_utc=now_near, rng=fake_rng)
        self.assertEqual(wait_avoided, 60)

        fake_rng2 = MagicMock()
        fake_rng2.randint.return_value = 0
        now_mid = datetime(2026, 12, 27, 12, 30, 0, tzinfo=timezone.utc)
        self.assertEqual(compute_sleep_seconds(12, now_utc=now_mid, rng=fake_rng2), 12)
        self.assertEqual(compute_sleep_seconds(1, now_utc=now_mid, rng=fake_rng2), MIN_WAIT_SECONDS)

        # 23:59:47 + 12s -> 23:59:59 -> pushed past :00:45 + 3 = :00:48 (+49s => 61s)
        fake_rng3 = MagicMock()
        fake_rng3.randint.side_effect = [0, 3]
        now_edge = datetime(2026, 12, 27, 23, 59, 47, tzinfo=timezone.utc)
        self.assertEqual(compute_sleep_seconds(12, now_utc=now_edge, rng=fake_rng3), 61)

    def test_aimd_backoff_and_recovery(self):
        fake_rng = MagicMock()
        fake_rng.randint.return_value = 7
        peak_utc = datetime(2026, 12, 27, 5, 0, 24, tzinfo=timezone.utc)
        new_base, pause_s, next_rl = apply_rate_limit_backoff(
            12, INITIAL_RATE_LIMIT_WAIT_SECONDS, now_utc=peak_utc, rng=fake_rng
        )
        self.assertEqual(new_base, 17)
        self.assertEqual(pause_s, INITIAL_RATE_LIMIT_WAIT_SECONDS + 7)
        self.assertEqual(next_rl, INITIAL_RATE_LIMIT_WAIT_SECONDS + 45)

        off_peak_utc = datetime(2026, 12, 27, 5, 17, 10, tzinfo=timezone.utc)
        new_base2, _, next_rl2 = apply_rate_limit_backoff(
            MAX_ADAPTIVE_WAIT_SECONDS - 2,
            MAX_RATE_LIMIT_WAIT_SECONDS - 5,
            now_utc=off_peak_utc,
            rng=fake_rng,
        )
        self.assertEqual(new_base2, MAX_ADAPTIVE_WAIT_SECONDS)
        self.assertEqual(next_rl2, MAX_RATE_LIMIT_WAIT_SECONDS)

        b, st, rec = maybe_recover_pace(BASE_WAIT_SECONDS + 5, PACE_RECOVERY_STREAK - 1)
        self.assertFalse(rec)
        self.assertEqual((b, st), (BASE_WAIT_SECONDS + 5, PACE_RECOVERY_STREAK - 1))

        b2, st2, rec2 = maybe_recover_pace(BASE_WAIT_SECONDS + 8, PACE_RECOVERY_STREAK)
        self.assertTrue(rec2)
        self.assertEqual((b2, st2), (BASE_WAIT_SECONDS + 3, 0))

    def test_should_run_direct_probe_and_rotation(self):
        # direct always True, capacity-report always False
        self.assertTrue(should_run_direct_probe("direct", "AD-1", 0.0, False, 999.0, 0.0, 60))
        self.assertFalse(should_run_direct_probe("capacity-report", "AD-1", 1000.0, True, 0.0, None, BASE_WAIT_SECONDS))

        # hybrid guards: ad checked by capacity, pace <= BASE+10, ad cooldown, global gap
        self.assertTrue(should_run_direct_probe("hybrid", "AD-1", 60.0, True, 60.0, None, BASE_WAIT_SECONDS))
        self.assertFalse(should_run_direct_probe("hybrid", "AD-1", 60.0, False, 60.0, None, BASE_WAIT_SECONDS))
        self.assertFalse(should_run_direct_probe("hybrid", "AD-1", 59.9, True, 60.0, None, BASE_WAIT_SECONDS))
        self.assertFalse(should_run_direct_probe("hybrid", "AD-1", 200.0, True, 60.0, 50.0, BASE_WAIT_SECONDS))
        self.assertTrue(
            should_run_direct_probe(
                "hybrid",
                "AD-1",
                50.0 + DIRECT_PROBE_MIN_GLOBAL_GAP_SECONDS,
                True,
                60.0,
                50.0,
                BASE_WAIT_SECONDS + 10,
            )
        )
        self.assertFalse(should_run_direct_probe("hybrid", "AD-1", 1000.0, True, 60.0, None, BASE_WAIT_SECONDS + 11))

        # Single-shot rotation: 2c-12g -> 1c-6g -> 1c-4g -> 2c-12g
        seq = [select_direct_probe_tiers(DEFAULT_CASCADE_TIERS, i) for i in range(4)]
        self.assertEqual([[t.name for t in s] for s in seq], [["2c-12g"], ["1c-6g"], ["1c-4g"], ["2c-12g"]])
        self.assertEqual(select_direct_probe_tiers([], 0), [])

    def test_find_existing_arm_instance_cycle_guard(self):
        client = MagicMock()
        cyclic_page = SimpleNamespace(
            data=[SimpleNamespace(id="ocid1.i.1", shape="VM.Standard.E2.1.Micro", lifecycle_state="RUNNING")],
            has_next_page=True,
            next_page="repeat-tok",
        )
        client.list_instances.return_value = cyclic_page
        self.assertIsNone(find_existing_arm_instance(client, "ocid1.tenancy.oc1..fake"))
        # First call without token, second with repeat-tok, then cycle detected and stopped
        self.assertEqual(client.list_instances.call_count, 2)

    def test_find_existing_arm_instance_pagination_and_mock_safety(self):
        client = MagicMock()
        page1 = SimpleNamespace(
            data=[SimpleNamespace(id="ocid1.i.1", shape="VM.Standard.E2.1.Micro", lifecycle_state="RUNNING")],
            has_next_page=True,
            next_page="tok-2",
        )
        page2 = SimpleNamespace(
            data=[SimpleNamespace(id="ocid1.i.2", shape="VM.Standard.A1.Flex", lifecycle_state="CREATING_IMAGE")],
            has_next_page=False,
            next_page=None,
        )
        client.list_instances.side_effect = [page1, page2]
        found = find_existing_arm_instance(client, "ocid1.tenancy.oc1..fake")
        self.assertIsNotNone(found)
        self.assertEqual(found.id, "ocid1.i.2")
        self.assertEqual(client.list_instances.call_count, 2)
        self.assertEqual(client.list_instances.call_args_list[1].kwargs["page"], "tok-2")

        # MagicMock response without real has_next_page=True must not loop forever
        mock_client = MagicMock()
        mock_client.list_instances.return_value = MagicMock(data=[])
        self.assertIsNone(find_existing_arm_instance(mock_client, "ocid1.tenancy.oc1..fake"))
        self.assertEqual(mock_client.list_instances.call_count, 1)

    def test_discover_ubuntu_arm_image_excludes_minimal_and_gpu(self):
        client = MagicMock()
        client.list_images.return_value = SimpleNamespace(
            data=[
                SimpleNamespace(id="ocid1.img.gpu", display_name="Canonical-Ubuntu-24.04-aarch64-GPU-2026.12"),
                SimpleNamespace(id="ocid1.img.min", display_name="Canonical-Ubuntu-24.04-Minimal-aarch64-2026.12"),
                SimpleNamespace(id="ocid1.img.ok", display_name="Canonical-Ubuntu-24.04-aarch64-2026.11.05-0"),
            ]
        )
        img_id, img_name = discover_ubuntu_arm_image(client, "ocid1.tenancy.oc1..fake")
        self.assertEqual(img_id, "ocid1.img.ok")
        self.assertEqual(img_name, "Canonical-Ubuntu-24.04-aarch64-2026.11.05-0")

    def test_attempt_cascade_launch_fallback_on_oohc(self):
        client = MagicMock()
        oohc = oci.exceptions.ServiceError(500, "OutOfHostCapacity", {}, "")
        created_inst = SimpleNamespace(id="ocid1.instance.oc1.iad.fake123", availability_domain="boCG:US-ASHBURN-AD-2")
        client.launch_instance.side_effect = [oohc, SimpleNamespace(data=created_inst)]

        with patch("scroll.time.sleep") as mock_sleep:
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
                inter_tier_delay_seconds=0.0,
            )
            mock_sleep.assert_not_called()

        self.assertIs(created, created_inst)
        self.assertIsNotNone(winner)
        self.assertEqual(winner.name, "1c-6g")
        self.assertIsNone(last_exc)
        self.assertEqual(client.launch_instance.call_count, 2)

        tok1 = client.launch_instance.call_args_list[0].kwargs.get("opc_retry_token")
        tok2 = client.launch_instance.call_args_list[1].kwargs.get("opc_retry_token")
        self.assertTrue(tok1 and tok2 and tok1 != tok2)

        first_det = client.launch_instance.call_args_list[0].args[0]
        second_det = client.launch_instance.call_args_list[1].args[0]
        self.assertEqual(first_det.shape_config.ocpus, 2.0)
        self.assertEqual(first_det.source_details.boot_volume_size_in_gbs, 200)
        self.assertEqual(second_det.shape_config.ocpus, 1.0)
        self.assertEqual(second_det.shape_config.memory_in_gbs, 6.0)
        self.assertEqual(second_det.source_details.boot_volume_size_in_gbs, 100)
        self.assertIsNone(second_det.is_pv_encryption_in_transit_enabled)

    def test_attempt_cascade_launch_inter_tier_delay_reaches_third_tier(self):
        client = MagicMock()
        oohc = oci.exceptions.ServiceError(500, "InternalError", {}, "Out of host capacity.")
        created_inst = SimpleNamespace(id="ocid1.instance.oc1.iad.fake789", availability_domain="boCG:US-ASHBURN-AD-1")
        client.launch_instance.side_effect = [oohc, oohc, SimpleNamespace(data=created_inst)]

        with patch("scroll.time.sleep") as mock_sleep:
            created, winner, last_exc = attempt_cascade_launch(
                compute_client=client,
                compartment_id="ocid1.tenancy.oc1..fake",
                ad_name="boCG:US-ASHBURN-AD-1",
                ad_short="AD-1",
                image_id="ocid1.image.oc1.iad.fake",
                subnet_id="ocid1.subnet.oc1.iad.fake",
                ssh_pub_key="ssh-ed25519 AAAA",
                candidates=list(DEFAULT_CASCADE_TIERS),
                attempts=7,
                inter_tier_delay_seconds=1.0,
            )
            self.assertEqual(mock_sleep.call_count, 2)
            mock_sleep.assert_called_with(1.0)

        self.assertIs(created, created_inst)
        self.assertEqual(winner.name, "1c-4g")
        self.assertIsNone(last_exc)
        third_det = client.launch_instance.call_args_list[2].args[0]
        self.assertEqual(third_det.shape_config.memory_in_gbs, 4.0)
        self.assertEqual(third_det.source_details.boot_volume_size_in_gbs, 50)

    def test_attempt_cascade_launch_stops_immediately_on_429(self):
        client = MagicMock()
        # Even if message contains "out of capacity", HTTP 429 must win
        err_429 = oci.exceptions.ServiceError(429, "TooManyRequests", {}, "Out of capacity; too many requests.")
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

    def test_attempt_cascade_launch_respects_deadline_before_next_tier(self):
        client = MagicMock()
        oohc = oci.exceptions.ServiceError(500, "OutOfHostCapacity", {}, "Out of host capacity.")
        client.launch_instance.side_effect = [oohc]

        with patch("scroll.time.monotonic", return_value=100.0), patch("scroll.time.sleep") as mock_sleep:
            created, winner, last_exc = attempt_cascade_launch(
                compute_client=client,
                compartment_id="ocid1.tenancy.oc1..fake",
                ad_name="boCG:US-ASHBURN-AD-1",
                ad_short="AD-1",
                image_id="ocid1.image.oc1.iad.fake",
                subnet_id="ocid1.subnet.oc1.iad.fake",
                ssh_pub_key="ssh-ed25519 AAAA",
                candidates=list(DEFAULT_CASCADE_TIERS),
                attempts=1,
                inter_tier_delay_seconds=1.0,
                deadline=99.0,
            )
            mock_sleep.assert_not_called()

        self.assertIsNone(created)
        self.assertIsNone(winner)
        self.assertIs(last_exc, oohc)
        self.assertEqual(client.launch_instance.call_count, 1)

    def test_attempt_cascade_launch_limit_exceeded_returns_existing_without_fake_boot_size(self):
        client = MagicMock()
        limit_err = oci.exceptions.ServiceError(400, "LimitExceeded", {}, "Limit exceeded.")
        existing_inst = SimpleNamespace(
            id="ocid1.instance.oc1.iad.existing1",
            shape="VM.Standard.A1.Flex",
            lifecycle_state="RUNNING",
            availability_domain="boCG:US-ASHBURN-AD-2",
            shape_config=SimpleNamespace(ocpus=1.0, memory_in_gbs=6.0),
        )
        client.launch_instance.side_effect = [limit_err]
        client.list_instances.return_value = SimpleNamespace(
            data=[existing_inst], has_next_page=False, next_page=None
        )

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
        self.assertIs(created, existing_inst)
        self.assertIsNone(winner)
        self.assertIsNone(last_exc)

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

    def test_resolve_tiers_and_strategy(self):
        self.assertEqual([t.name for t in resolve_tiers("cascade")], ["2c-12g", "1c-6g", "1c-4g"])
        self.assertEqual([t.name for t in resolve_tiers("primary-only")], ["2c-12g"])
        self.assertEqual([t.name for t in resolve_tiers("fallback-only")], ["1c-6g", "1c-4g"])
        with self.assertRaises(ValueError):
            resolve_tiers("invalid-mode")

        self.assertEqual(resolve_strategy("hybrid"), "hybrid")
        self.assertEqual(resolve_strategy("CAPACITY-REPORT"), "capacity-report")
        self.assertEqual(resolve_strategy("direct"), "direct")
        with self.assertRaises(ValueError):
            resolve_strategy("unknown")

    def test_format_specs_summary_under_worker_limit(self):
        cascade_str = format_specs_summary(DEFAULT_CASCADE_TIERS)
        self.assertEqual(
            cascade_str,
            "Cascada: 2c/12G (200G) -> 1c/6G (100G) -> 1c/4G (50G) | Ubuntu 24.04 ARM",
        )
        self.assertLessEqual(len(cascade_str), 120)
        winner_str = format_specs_summary(DEFAULT_CASCADE_TIERS, winner=DEFAULT_CASCADE_TIERS[1])
        self.assertEqual(winner_str, "1 OCPU / 6 GB RAM / 100 GB SSD / Ubuntu 24.04 ARM64")
        self.assertLessEqual(len(winner_str), 120)

    def _make_fake_bundle_env(self) -> dict[str, str]:
        bundle = {
            "user": "ocid1.user.oc1..fakeuser",
            "fingerprint": "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99",
            "tenancy": "ocid1.tenancy.oc1..faketenancy",
            "region": "us-ashburn-1",
            "key_pem": "FAKE_PEM",
            "ssh_pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyMaterial test@local",
        }
        return {"OCI_BUNDLE": base64.b64encode(json.dumps(bundle).encode()).decode()}

    def test_run_recovers_instance_after_network_timeout_on_launch(self):
        identity_client = MagicMock()
        identity_client.list_availability_domains.return_value = SimpleNamespace(
            data=[SimpleNamespace(name="abc:US-ASHBURN-AD-1")]
        )
        compute_client = MagicMock()
        created_inst = SimpleNamespace(
            id="ocid1.instance.oc1.iad.createdaftertimeout",
            shape="VM.Standard.A1.Flex",
            lifecycle_state="PROVISIONING",
            availability_domain="abc:US-ASHBURN-AD-1",
            shape_config=SimpleNamespace(ocpus=1.0, memory_in_gbs=6.0),
        )
        # First idempotency check -> empty; post-timeout check -> created instance
        compute_client.list_instances.side_effect = [
            SimpleNamespace(data=[], has_next_page=False, next_page=None),
            SimpleNamespace(data=[created_inst], has_next_page=False, next_page=None),
        ]
        compute_client.launch_instance.side_effect = TimeoutError("read timed out")
        pub_mock = MagicMock()

        with patch.dict(os.environ, self._make_fake_bundle_env(), clear=False), \
             patch("scroll.build_oci_config", return_value={"tenancy": "ocid1.tenancy.oc1..faketenancy"}), \
             patch("oci.identity.IdentityClient", return_value=identity_client), \
             patch("oci.core.ComputeClient", return_value=compute_client), \
             patch("oci.core.VirtualNetworkClient", return_value=MagicMock()), \
             patch("scroll.discover_ubuntu_arm_image", return_value=("ocid1.img.1", "Ubuntu-24.04")), \
             patch("scroll.ensure_public_subnet", return_value="ocid1.subnet.1"), \
             patch("scroll.StatusPublisher", return_value=pub_mock), \
             patch("scroll.send_webhook_notification") as webhook_mock:
            rc = scroll.run(max_hours_override=0.1, mode="cascade", strategy="direct")

        self.assertEqual(rc, 0)
        states = [c.kwargs["state"] for c in pub_mock.publish.call_args_list]
        self.assertIn("FOUND", states)
        webhook_mock.assert_called_once()

    def test_run_returns_error_when_all_ads_unsupported(self):
        identity_client = MagicMock()
        identity_client.list_availability_domains.return_value = SimpleNamespace(
            data=[
                SimpleNamespace(name="abc:US-ASHBURN-AD-1"),
                SimpleNamespace(name="abc:US-ASHBURN-AD-2"),
            ]
        )
        compute_client = MagicMock()
        compute_client.list_instances.return_value = SimpleNamespace(data=[], has_next_page=False, next_page=None)
        unsupported_rows = [
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=t.ocpus, memory_in_gbs=t.memory_in_gbs),
                availability_status="HARDWARE_NOT_SUPPORTED",
            )
            for t in DEFAULT_CASCADE_TIERS
        ]
        compute_client.create_compute_capacity_report.return_value = SimpleNamespace(
            data=SimpleNamespace(shape_availabilities=unsupported_rows)
        )
        pub_mock = MagicMock()

        with patch.dict(os.environ, self._make_fake_bundle_env(), clear=False), \
             patch("scroll.build_oci_config", return_value={"tenancy": "ocid1.tenancy.oc1..faketenancy"}), \
             patch("oci.identity.IdentityClient", return_value=identity_client), \
             patch("oci.core.ComputeClient", return_value=compute_client), \
             patch("oci.core.VirtualNetworkClient", return_value=MagicMock()), \
             patch("scroll.discover_ubuntu_arm_image", return_value=("ocid1.img.1", "Ubuntu-24.04")), \
             patch("scroll.ensure_public_subnet", return_value="ocid1.subnet.1"), \
             patch("scroll.StatusPublisher", return_value=pub_mock):
            rc = scroll.run(max_hours_override=0.1, mode="cascade", strategy="capacity-report")

        self.assertEqual(rc, 1)
        # Both ADs checked sequentially without skipping AD-2
        checked_ads = [
            c.args[0].availability_domain
            for c in compute_client.create_compute_capacity_report.call_args_list
        ]
        self.assertEqual(checked_ads, ["abc:US-ASHBURN-AD-1", "abc:US-ASHBURN-AD-2"])
        self.assertEqual(pub_mock.publish.call_args_list[-1].kwargs["state"], "ERROR")

    def test_run_status_publisher_time_throttle(self):
        identity_client = MagicMock()
        identity_client.list_availability_domains.return_value = SimpleNamespace(
            data=[SimpleNamespace(name="abc:US-ASHBURN-AD-1")]
        )
        compute_client = MagicMock()
        compute_client.list_instances.return_value = SimpleNamespace(data=[], has_next_page=False, next_page=None)
        oohc_rows = [
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=t.ocpus, memory_in_gbs=t.memory_in_gbs),
                availability_status="OUT_OF_HOST_CAPACITY",
            )
            for t in DEFAULT_CASCADE_TIERS
        ]
        compute_client.create_compute_capacity_report.return_value = SimpleNamespace(
            data=SimpleNamespace(shape_availabilities=oohc_rows)
        )
        pub_mock = MagicMock()
        fake_now = [0.0]

        def fake_monotonic():
            return fake_now[0]

        def fake_sleep(secs):
            # Advance 40s per iteration -> 5 iterations = 200s total (< 240s throttle)
            fake_now[0] += 40.0

        with patch.dict(os.environ, self._make_fake_bundle_env(), clear=False), \
             patch("scroll.build_oci_config", return_value={"tenancy": "ocid1.tenancy.oc1..faketenancy"}), \
             patch("oci.identity.IdentityClient", return_value=identity_client), \
             patch("oci.core.ComputeClient", return_value=compute_client), \
             patch("oci.core.VirtualNetworkClient", return_value=MagicMock()), \
             patch("scroll.discover_ubuntu_arm_image", return_value=("ocid1.img.1", "Ubuntu-24.04")), \
             patch("scroll.ensure_public_subnet", return_value="ocid1.subnet.1"), \
             patch("scroll.StatusPublisher", return_value=pub_mock), \
             patch("scroll.time.monotonic", side_effect=fake_monotonic), \
             patch("scroll.time.sleep", side_effect=fake_sleep):
            rc = scroll.run(max_hours_override=0.05, mode="cascade", strategy="capacity-report")

        # 0.05h = 180s -> 5 attempts (at 0, 40, 80, 120, 160), all within STATUS_PUBLISH_INTERVAL_SECONDS=240
        self.assertEqual(rc, 0)
        self.assertGreaterEqual(compute_client.create_compute_capacity_report.call_count, 4)
        searching_calls = [
            c.kwargs["run_attempts"]
            for c in pub_mock.publish.call_args_list
            if c.kwargs["state"] == "SEARCHING"
        ]
        # Only initial (0) and attempt #1 should have published SEARCHING; attempts 2..5 throttled
        self.assertEqual(searching_calls, [0, 1])
        self.assertLess(180.0, STATUS_PUBLISH_INTERVAL_SECONDS)

    def test_run_hybrid_direct_probe_succeeds_despite_oohc_reports(self):
        identity_client = MagicMock()
        identity_client.list_availability_domains.return_value = SimpleNamespace(
            data=[
                SimpleNamespace(name="abc:US-ASHBURN-AD-1"),
                SimpleNamespace(name="abc:US-ASHBURN-AD-2"),
                SimpleNamespace(name="abc:US-ASHBURN-AD-3"),
            ]
        )
        compute_client = MagicMock()
        compute_client.list_instances.return_value = SimpleNamespace(data=[], has_next_page=False, next_page=None)
        oohc_rows = [
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=t.ocpus, memory_in_gbs=t.memory_in_gbs),
                availability_status="OUT_OF_HOST_CAPACITY",
            )
            for t in DEFAULT_CASCADE_TIERS
        ]
        compute_client.create_compute_capacity_report.return_value = SimpleNamespace(
            data=SimpleNamespace(shape_availabilities=oohc_rows)
        )
        created_inst = SimpleNamespace(
            id="ocid1.instance.oc1.iad.directwin",
            availability_domain="abc:US-ASHBURN-AD-1",
        )
        compute_client.launch_instance.return_value = SimpleNamespace(data=created_inst)
        pub_mock = MagicMock()
        fake_now = [0.0]

        def fake_monotonic():
            return fake_now[0]

        def fake_sleep(secs):
            fake_now[0] += 15.0

        with patch.dict(os.environ, self._make_fake_bundle_env(), clear=False), \
             patch("scroll.build_oci_config", return_value={"tenancy": "ocid1.tenancy.oc1..faketenancy"}), \
             patch("oci.identity.IdentityClient", return_value=identity_client), \
             patch("oci.core.ComputeClient", return_value=compute_client), \
             patch("oci.core.VirtualNetworkClient", return_value=MagicMock()), \
             patch("scroll.discover_ubuntu_arm_image", return_value=("ocid1.img.1", "Ubuntu-24.04")), \
             patch("scroll.ensure_public_subnet", return_value="ocid1.subnet.1"), \
             patch("scroll.StatusPublisher", return_value=pub_mock), \
             patch("scroll.send_webhook_notification") as webhook_mock, \
             patch("scroll.time.monotonic", side_effect=fake_monotonic), \
             patch("scroll.time.sleep", side_effect=fake_sleep):
            rc = scroll.run(max_hours_override=0.1, mode="cascade", strategy="hybrid")

        self.assertEqual(rc, 0)
        # At t=0,15,30 (warmup <60s) AD-1,AD-2,AD-3 checked; at t=45 AD-1 still <60s; at t=60 AD-2 probed (1st single-shot)
        self.assertEqual(compute_client.create_compute_capacity_report.call_count, 4)
        self.assertEqual(compute_client.launch_instance.call_count, 1)
        self.assertEqual(
            compute_client.launch_instance.call_args.args[0].availability_domain,
            "abc:US-ASHBURN-AD-2",
        )
        self.assertEqual(pub_mock.publish.call_args_list[-1].kwargs["state"], "FOUND")
        webhook_mock.assert_called_once()

    def test_run_hybrid_direct_probe_429_decoupled_from_capacity_report(self):
        identity_client = MagicMock()
        identity_client.list_availability_domains.return_value = SimpleNamespace(
            data=[
                SimpleNamespace(name="abc:US-ASHBURN-AD-1"),
                SimpleNamespace(name="abc:US-ASHBURN-AD-2"),
                SimpleNamespace(name="abc:US-ASHBURN-AD-3"),
            ]
        )
        oohc_rows = [
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=t.ocpus, memory_in_gbs=t.memory_in_gbs),
                availability_status="OUT_OF_HOST_CAPACITY",
            )
            for t in DEFAULT_CASCADE_TIERS
        ]
        compute_client = MagicMock()
        compute_client.list_instances.return_value = SimpleNamespace(data=[], has_next_page=False, next_page=None)
        compute_client.create_compute_capacity_report.return_value = SimpleNamespace(
            data=SimpleNamespace(shape_availabilities=oohc_rows)
        )
        # AD-3 probes first at t=60 and gets 429; must NOT slow down CapacityReport or sleep 60-75s,
        # and must stay cooled down past 840s (14m normal cooldown) until 1560s (25m 429 cooldown).
        compute_client.launch_instance.side_effect = oci.exceptions.ServiceError(
            429, "TooManyRequests", {}, "Too many requests"
        )
        pub_mock = MagicMock()
        fake_now = [0.0]
        sleeps = []
        probe_times = []

        def fake_launch(*args, **kwargs):
            probe_times.append((fake_now[0], args[0].availability_domain))
            raise oci.exceptions.ServiceError(429, "TooManyRequests", {}, "Too many requests")

        compute_client.launch_instance.side_effect = fake_launch

        def fake_monotonic():
            return fake_now[0]

        def fake_sleep(secs):
            sleeps.append(secs)
            fake_now[0] += float(secs)

        # Window = 1600s (~0.444h): checks AD-3 stays blocked at t=900..1559s and only unlocks >= 1560s
        with patch.dict(os.environ, self._make_fake_bundle_env(), clear=False), \
             patch("scroll.build_oci_config", return_value={"tenancy": "ocid1.tenancy.oc1..faketenancy"}), \
             patch("oci.identity.IdentityClient", return_value=identity_client), \
             patch("oci.core.ComputeClient", return_value=compute_client), \
             patch("oci.core.VirtualNetworkClient", return_value=MagicMock()), \
             patch("scroll.discover_ubuntu_arm_image", return_value=("ocid1.img.1", "Ubuntu-24.04")), \
             patch("scroll.ensure_public_subnet", return_value="ocid1.subnet.1"), \
             patch("scroll.StatusPublisher", return_value=pub_mock), \
             patch("scroll.compute_sleep_seconds", return_value=12), \
             patch("scroll.time.monotonic", side_effect=fake_monotonic), \
             patch("scroll.time.sleep", side_effect=fake_sleep):
            rc = scroll.run(max_hours_override=1600.0 / 3600.0, mode="cascade", strategy="hybrid")

        self.assertEqual(rc, 0)
        final_call = pub_mock.publish.call_args_list[-1].kwargs
        self.assertEqual(final_call["pace_seconds"], BASE_WAIT_SECONDS)
        # No 60-75s global pause happened; every sleep stayed at 12s (or final clipped remainder)
        self.assertTrue(all(s <= BASE_WAIT_SECONDS for s in sleeps), f"Unexpected long sleep: {sleeps}")
        self.assertEqual(probe_times[0], (60.0, "abc:US-ASHBURN-AD-3"))
        ad3_times = [t for t, ad in probe_times if ad == "abc:US-ASHBURN-AD-3"]
        self.assertGreaterEqual(len(ad3_times), 2, f"Expected AD-3 to unlock after 25m: {probe_times}")
        self.assertGreaterEqual(ad3_times[1] - ad3_times[0], DIRECT_PROBE_429_COOLDOWN_SECONDS)
        self.assertGreater(compute_client.create_compute_capacity_report.call_count, 100)

    def test_run_hybrid_direct_probe_oohc_does_not_reset_capacity_report_rate_limit(self):
        identity_client = MagicMock()
        identity_client.list_availability_domains.return_value = SimpleNamespace(
            data=[SimpleNamespace(name="abc:US-ASHBURN-AD-1")]
        )
        oohc_rows = [
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=t.ocpus, memory_in_gbs=t.memory_in_gbs),
                availability_status="OUT_OF_HOST_CAPACITY",
            )
            for t in DEFAULT_CASCADE_TIERS
        ]
        # #1: CapacityReport 429 (rate_limit_wait 60->105, pace 12->22, sleep 60..75s -> past 60s warmup!)
        # #2: hybrid direct probe fires -> returns OOHC (MUST NOT reset rate_limit_wait back to 60s!)
        # #3: CapacityReport 429 (MUST pause 105..120s, proving state stayed decoupled!)
        compute_client = MagicMock()
        compute_client.list_instances.return_value = SimpleNamespace(data=[], has_next_page=False, next_page=None)
        compute_client.create_compute_capacity_report.side_effect = [
            oci.exceptions.ServiceError(429, "TooManyRequests", {}, "cap 429 #1"),
            oci.exceptions.ServiceError(429, "TooManyRequests", {}, "cap 429 #2"),
        ]
        compute_client.launch_instance.side_effect = oci.exceptions.ServiceError(
            500, "OutOfHostCapacity", {}, "Out of host capacity."
        )
        pub_mock = MagicMock()
        fake_now = [0.0]
        sleeps = []

        def fake_monotonic():
            return fake_now[0]

        def fake_sleep(secs):
            sleeps.append(secs)
            fake_now[0] += 70.0

        with patch.dict(os.environ, self._make_fake_bundle_env(), clear=False), \
             patch("scroll.build_oci_config", return_value={"tenancy": "ocid1.tenancy.oc1..faketenancy"}), \
             patch("oci.identity.IdentityClient", return_value=identity_client), \
             patch("oci.core.ComputeClient", return_value=compute_client), \
             patch("oci.core.VirtualNetworkClient", return_value=MagicMock()), \
             patch("scroll.discover_ubuntu_arm_image", return_value=("ocid1.img.1", "Ubuntu-24.04")), \
             patch("scroll.ensure_public_subnet", return_value="ocid1.subnet.1"), \
             patch("scroll.StatusPublisher", return_value=pub_mock), \
             patch("scroll.time.monotonic", side_effect=fake_monotonic), \
             patch("scroll.time.sleep", side_effect=fake_sleep):
            # Force AD-1 to be marked capacity-checked first by running 1 OOHC before #1 429
            compute_client.create_compute_capacity_report.side_effect = [
                SimpleNamespace(data=SimpleNamespace(shape_availabilities=oohc_rows)),
                oci.exceptions.ServiceError(429, "TooManyRequests", {}, "cap 429 #1"),
                oci.exceptions.ServiceError(429, "TooManyRequests", {}, "cap 429 #2"),
            ]
            # 0.2h = 720s -> #1 OOHC (t=0), #2 cap 429 (t=70, pause 60..75), #3 probe OOHC (t=140), #4 cap 429 (t=210, pause 105..120)
            rc = scroll.run(max_hours_override=0.2, mode="cascade", strategy="hybrid")

        self.assertEqual(rc, 0)
        self.assertEqual(compute_client.launch_instance.call_count, 1)
        self.assertLessEqual(sleeps[1], INITIAL_RATE_LIMIT_WAIT_SECONDS + 15)
        self.assertGreaterEqual(sleeps[3], INITIAL_RATE_LIMIT_WAIT_SECONDS + 45)

    def test_run_hybrid_available_launch_429_applies_global_backoff_and_ad_cooldown(self):
        identity_client = MagicMock()
        identity_client.list_availability_domains.return_value = SimpleNamespace(
            data=[SimpleNamespace(name="abc:US-ASHBURN-AD-1")]
        )
        avail_rows = [
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=t.ocpus, memory_in_gbs=t.memory_in_gbs),
                availability_status="AVAILABLE",
            )
            for t in DEFAULT_CASCADE_TIERS
        ]
        compute_client = MagicMock()
        compute_client.list_instances.return_value = SimpleNamespace(data=[], has_next_page=False, next_page=None)
        compute_client.create_compute_capacity_report.return_value = SimpleNamespace(
            data=SimpleNamespace(shape_availabilities=avail_rows)
        )
        compute_client.launch_instance.side_effect = oci.exceptions.ServiceError(
            429, "TooManyRequests", {}, "launch 429"
        )
        pub_mock = MagicMock()
        fake_now = [0.0]
        sleeps = []

        def fake_monotonic():
            return fake_now[0]

        def fake_sleep(secs):
            sleeps.append(secs)
            fake_now[0] += float(secs)

        with patch.dict(os.environ, self._make_fake_bundle_env(), clear=False), \
             patch("scroll.build_oci_config", return_value={"tenancy": "ocid1.tenancy.oc1..faketenancy"}), \
             patch("oci.identity.IdentityClient", return_value=identity_client), \
             patch("oci.core.ComputeClient", return_value=compute_client), \
             patch("oci.core.VirtualNetworkClient", return_value=MagicMock()), \
             patch("scroll.discover_ubuntu_arm_image", return_value=("ocid1.img.1", "Ubuntu-24.04")), \
             patch("scroll.ensure_public_subnet", return_value="ocid1.subnet.1"), \
             patch("scroll.StatusPublisher", return_value=pub_mock), \
             patch("scroll.time.monotonic", side_effect=fake_monotonic), \
             patch("scroll.time.sleep", side_effect=fake_sleep):
            rc = scroll.run(max_hours_override=0.05, mode="cascade", strategy="hybrid")

        self.assertEqual(rc, 0)
        # First launch 429 must trigger global backoff (60..75s pause and pace > BASE_WAIT_SECONDS)
        self.assertGreaterEqual(sleeps[0], INITIAL_RATE_LIMIT_WAIT_SECONDS)
        self.assertGreater(pub_mock.publish.call_args_list[-1].kwargs["pace_seconds"], BASE_WAIT_SECONDS)

    def test_run_hybrid_direct_probe_limit_exceeded_rotates_and_stops_on_last_tier(self):
        identity_client = MagicMock()
        identity_client.list_availability_domains.return_value = SimpleNamespace(
            data=[SimpleNamespace(name="abc:US-ASHBURN-AD-1")]
        )
        oohc_rows = [
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=t.ocpus, memory_in_gbs=t.memory_in_gbs),
                availability_status="OUT_OF_HOST_CAPACITY",
            )
            for t in DEFAULT_CASCADE_TIERS
        ]
        limit_err = oci.exceptions.ServiceError(400, "LimitExceeded", {}, "Boot volume limit")
        compute_client = MagicMock()
        compute_client.list_instances.return_value = SimpleNamespace(data=[], has_next_page=False, next_page=None)
        compute_client.create_compute_capacity_report.return_value = SimpleNamespace(
            data=SimpleNamespace(shape_availabilities=oohc_rows)
        )
        compute_client.launch_instance.side_effect = [limit_err, limit_err, limit_err]
        pub_mock = MagicMock()
        fake_now = [0.0]

        def fake_monotonic():
            return fake_now[0]

        def fake_sleep(secs):
            fake_now[0] += DIRECT_PROBE_AD_COOLDOWN_SECONDS

        with patch.dict(os.environ, self._make_fake_bundle_env(), clear=False), \
             patch("scroll.build_oci_config", return_value={"tenancy": "ocid1.tenancy.oc1..faketenancy"}), \
             patch("oci.identity.IdentityClient", return_value=identity_client), \
             patch("oci.core.ComputeClient", return_value=compute_client), \
             patch("oci.core.VirtualNetworkClient", return_value=MagicMock()), \
             patch("scroll.discover_ubuntu_arm_image", return_value=("ocid1.img.1", "Ubuntu-24.04")), \
             patch("scroll.ensure_public_subnet", return_value="ocid1.subnet.1"), \
             patch("scroll.StatusPublisher", return_value=pub_mock), \
             patch("scroll.time.monotonic", side_effect=fake_monotonic), \
             patch("scroll.time.sleep", side_effect=fake_sleep):
            rc = scroll.run(max_hours_override=2.0, mode="cascade", strategy="hybrid")

        # 2c-12g (continue) -> 1c-6g (continue) -> 1c-4g (last eligible tier -> ERROR exit 1)
        self.assertEqual(rc, 1)
        mem_seq = [c.args[0].shape_config.memory_in_gbs for c in compute_client.launch_instance.call_args_list]
        self.assertEqual(mem_seq, [12.0, 6.0, 4.0])
        self.assertEqual(pub_mock.publish.call_args_list[-1].kwargs["state"], "ERROR")

    def test_run_hybrid_direct_probe_rotates_single_tier_per_ad_with_cooldown(self):
        identity_client = MagicMock()
        identity_client.list_availability_domains.return_value = SimpleNamespace(
            data=[SimpleNamespace(name="abc:US-ASHBURN-AD-1")]
        )
        oohc_rows = [
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=t.ocpus, memory_in_gbs=t.memory_in_gbs),
                availability_status="OUT_OF_HOST_CAPACITY",
            )
            for t in DEFAULT_CASCADE_TIERS
        ]
        oohc_err = oci.exceptions.ServiceError(500, "OutOfHostCapacity", {}, "Out of host capacity.")
        created_inst = SimpleNamespace(
            id="ocid1.instance.oc1.iad.thirdtier",
            availability_domain="abc:US-ASHBURN-AD-1",
        )
        compute_client = MagicMock()
        compute_client.list_instances.return_value = SimpleNamespace(data=[], has_next_page=False, next_page=None)
        compute_client.create_compute_capacity_report.return_value = SimpleNamespace(
            data=SimpleNamespace(shape_availabilities=oohc_rows)
        )
        compute_client.launch_instance.side_effect = [
            oohc_err,
            oohc_err,
            SimpleNamespace(data=created_inst),
        ]
        pub_mock = MagicMock()
        fake_now = [0.0]

        def fake_monotonic():
            return fake_now[0]

        def fake_sleep(secs):
            fake_now[0] += DIRECT_PROBE_AD_COOLDOWN_SECONDS / 2.0

        with patch.dict(os.environ, self._make_fake_bundle_env(), clear=False), \
             patch("scroll.build_oci_config", return_value={"tenancy": "ocid1.tenancy.oc1..faketenancy"}), \
             patch("oci.identity.IdentityClient", return_value=identity_client), \
             patch("oci.core.ComputeClient", return_value=compute_client), \
             patch("oci.core.VirtualNetworkClient", return_value=MagicMock()), \
             patch("scroll.discover_ubuntu_arm_image", return_value=("ocid1.img.1", "Ubuntu-24.04")), \
             patch("scroll.ensure_public_subnet", return_value="ocid1.subnet.1"), \
             patch("scroll.StatusPublisher", return_value=pub_mock), \
             patch("scroll.send_webhook_notification"), \
             patch("scroll.time.monotonic", side_effect=fake_monotonic), \
             patch("scroll.time.sleep", side_effect=fake_sleep):
            rc = scroll.run(max_hours_override=1.0, mode="cascade", strategy="hybrid")

        self.assertEqual(rc, 0)
        self.assertEqual(compute_client.launch_instance.call_count, 3)
        mem_seq = [
            c.args[0].shape_config.memory_in_gbs
            for c in compute_client.launch_instance.call_args_list
        ]
        self.assertEqual(mem_seq, [12.0, 6.0, 4.0])

    def test_run_round2_ad_removal_does_not_skip_next_ad(self):
        identity_client = MagicMock()
        identity_client.list_availability_domains.return_value = SimpleNamespace(
            data=[
                SimpleNamespace(name="abc:US-ASHBURN-AD-1"),
                SimpleNamespace(name="abc:US-ASHBURN-AD-2"),
                SimpleNamespace(name="abc:US-ASHBURN-AD-3"),
            ]
        )
        oohc_rows = [
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=t.ocpus, memory_in_gbs=t.memory_in_gbs),
                availability_status="OUT_OF_HOST_CAPACITY",
            )
            for t in DEFAULT_CASCADE_TIERS
        ]
        unsup_rows = [
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=t.ocpus, memory_in_gbs=t.memory_in_gbs),
                availability_status="HARDWARE_NOT_SUPPORTED",
            )
            for t in DEFAULT_CASCADE_TIERS
        ]
        compute_client = MagicMock()
        compute_client.list_instances.return_value = SimpleNamespace(data=[], has_next_page=False, next_page=None)
        # Round 1: AD-1/AD-2/AD-3 OOHC. Round 2: AD-1 unsupported -> MUST check AD-2 next (not skip to AD-3)
        compute_client.create_compute_capacity_report.side_effect = [
            SimpleNamespace(data=SimpleNamespace(shape_availabilities=oohc_rows)),
            SimpleNamespace(data=SimpleNamespace(shape_availabilities=oohc_rows)),
            SimpleNamespace(data=SimpleNamespace(shape_availabilities=oohc_rows)),
            SimpleNamespace(data=SimpleNamespace(shape_availabilities=unsup_rows)),
            SimpleNamespace(data=SimpleNamespace(shape_availabilities=unsup_rows)),
            SimpleNamespace(data=SimpleNamespace(shape_availabilities=unsup_rows)),
        ]
        pub_mock = MagicMock()

        with patch.dict(os.environ, self._make_fake_bundle_env(), clear=False), \
             patch("scroll.build_oci_config", return_value={"tenancy": "ocid1.tenancy.oc1..faketenancy"}), \
             patch("oci.identity.IdentityClient", return_value=identity_client), \
             patch("oci.core.ComputeClient", return_value=compute_client), \
             patch("oci.core.VirtualNetworkClient", return_value=MagicMock()), \
             patch("scroll.discover_ubuntu_arm_image", return_value=("ocid1.img.1", "Ubuntu-24.04")), \
             patch("scroll.ensure_public_subnet", return_value="ocid1.subnet.1"), \
             patch("scroll.StatusPublisher", return_value=pub_mock), \
             patch("scroll.time.sleep"):
            rc = scroll.run(max_hours_override=0.1, mode="cascade", strategy="capacity-report")

        self.assertEqual(rc, 1)
        checked = [
            c.args[0].availability_domain
            for c in compute_client.create_compute_capacity_report.call_args_list
        ]
        self.assertEqual(
            checked,
            [
                "abc:US-ASHBURN-AD-1",
                "abc:US-ASHBURN-AD-2",
                "abc:US-ASHBURN-AD-3",
                "abc:US-ASHBURN-AD-1",
                "abc:US-ASHBURN-AD-2",
                "abc:US-ASHBURN-AD-3",
            ],
        )

    def test_run_limit_exceeded_recovers_without_fake_ssd_and_handles_transient_lookup(self):
        identity_client = MagicMock()
        identity_client.list_availability_domains.return_value = SimpleNamespace(
            data=[SimpleNamespace(name="abc:US-ASHBURN-AD-1")]
        )
        existing_inst = SimpleNamespace(
            id="ocid1.instance.oc1.iad.foundonlimit",
            shape="VM.Standard.A1.Flex",
            lifecycle_state="RUNNING",
            availability_domain="abc:US-ASHBURN-AD-1",
            shape_config=SimpleNamespace(ocpus=1.0, memory_in_gbs=6.0),
        )
        compute_client = MagicMock()
        compute_client.list_instances.side_effect = [
            SimpleNamespace(data=[], has_next_page=False, next_page=None),
            SimpleNamespace(data=[existing_inst], has_next_page=False, next_page=None),
        ]
        compute_client.launch_instance.side_effect = oci.exceptions.ServiceError(
            400, "LimitExceeded", {}, "Limit reached"
        )
        pub_mock = MagicMock()

        with patch.dict(os.environ, self._make_fake_bundle_env(), clear=False), \
             patch("scroll.build_oci_config", return_value={"tenancy": "ocid1.tenancy.oc1..faketenancy"}), \
             patch("oci.identity.IdentityClient", return_value=identity_client), \
             patch("oci.core.ComputeClient", return_value=compute_client), \
             patch("oci.core.VirtualNetworkClient", return_value=MagicMock()), \
             patch("scroll.discover_ubuntu_arm_image", return_value=("ocid1.img.1", "Ubuntu-24.04")), \
             patch("scroll.ensure_public_subnet", return_value="ocid1.subnet.1"), \
             patch("scroll.StatusPublisher", return_value=pub_mock), \
             patch("scroll.send_webhook_notification") as webhook_mock:
            rc = scroll.run(max_hours_override=0.1, mode="cascade", strategy="direct")

        self.assertEqual(rc, 0)
        found_call = pub_mock.publish.call_args_list[-1].kwargs
        self.assertEqual(found_call["state"], "FOUND")
        self.assertNotIn("200 GB SSD", found_call["specs"])
        self.assertIn("detectada activa", found_call["last_result"])
        webhook_mock.assert_called_once()

    def test_run_429_precedence_and_recovery_does_not_suppress_direct_probe(self):
        identity_client = MagicMock()
        identity_client.list_availability_domains.return_value = SimpleNamespace(
            data=[SimpleNamespace(name="abc:US-ASHBURN-AD-1")]
        )
        oohc_rows = [
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=t.ocpus, memory_in_gbs=t.memory_in_gbs),
                availability_status="OUT_OF_HOST_CAPACITY",
            )
            for t in DEFAULT_CASCADE_TIERS
        ]
        # Attempt 1: CapacityReport 429 with "out of capacity" msg (must count as 429, pace 12 -> 22, rec=0)
        # Attempts 2..21: 20 OOHC reports -> recovery triggers on #21 (pace 22 -> 17, rec=0)
        # Attempt 22 (past warmup 60s, pace=17 <= 22): fires single-shot direct probe and wins!
        reports = [
            oci.exceptions.ServiceError(429, "TooManyRequests", {}, "Out of capacity.")
        ] + [
            SimpleNamespace(data=SimpleNamespace(shape_availabilities=oohc_rows))
            for _ in range(20)
        ]
        compute_client = MagicMock()
        compute_client.list_instances.return_value = SimpleNamespace(data=[], has_next_page=False, next_page=None)
        compute_client.create_compute_capacity_report.side_effect = reports
        created_inst = SimpleNamespace(
            id="ocid1.instance.oc1.iad.afterrecovery",
            availability_domain="abc:US-ASHBURN-AD-1",
        )
        compute_client.launch_instance.return_value = SimpleNamespace(data=created_inst)
        pub_mock = MagicMock()
        fake_now = [0.0]

        def fake_monotonic():
            return fake_now[0]

        def fake_sleep(secs):
            # Advance only 2s per OOHC so t=60 warmup is reached right at attempt #22
            fake_now[0] += 20.0 if len(reports) == 21 and fake_now[0] == 0.0 else 2.0

        with patch.dict(os.environ, self._make_fake_bundle_env(), clear=False), \
             patch("scroll.build_oci_config", return_value={"tenancy": "ocid1.tenancy.oc1..faketenancy"}), \
             patch("oci.identity.IdentityClient", return_value=identity_client), \
             patch("oci.core.ComputeClient", return_value=compute_client), \
             patch("oci.core.VirtualNetworkClient", return_value=MagicMock()), \
             patch("scroll.discover_ubuntu_arm_image", return_value=("ocid1.img.1", "Ubuntu-24.04")), \
             patch("scroll.ensure_public_subnet", return_value="ocid1.subnet.1"), \
             patch("scroll.StatusPublisher", return_value=pub_mock), \
             patch("scroll.send_webhook_notification"), \
             patch("scroll.time.monotonic", side_effect=fake_monotonic), \
             patch("scroll.time.sleep", side_effect=fake_sleep):
            rc = scroll.run(max_hours_override=0.1, mode="cascade", strategy="hybrid")

        self.assertEqual(rc, 0)
        found_call = pub_mock.publish.call_args_list[-1].kwargs
        self.assertEqual(found_call["rate_limits_429"], 1)
        self.assertEqual(found_call["run_attempts"], 22)
        self.assertEqual(found_call["pace_seconds"], BASE_WAIT_SECONDS + 5)

    def test_run_limit_exceeded_transient_lookup_retries_instead_of_crashing(self):
        identity_client = MagicMock()
        identity_client.list_availability_domains.return_value = SimpleNamespace(
            data=[SimpleNamespace(name="abc:US-ASHBURN-AD-1")]
        )
        created_inst = SimpleNamespace(
            id="ocid1.instance.oc1.iad.afterlimitretry",
            availability_domain="abc:US-ASHBURN-AD-1",
        )
        compute_client = MagicMock()
        compute_client.list_instances.side_effect = [
            SimpleNamespace(data=[], has_next_page=False, next_page=None),
            TimeoutError("list_instances transient timeout"),
        ]
        compute_client.launch_instance.side_effect = [
            oci.exceptions.ServiceError(400, "LimitExceeded", {}, "Limit reached"),
            SimpleNamespace(data=created_inst),
        ]
        pub_mock = MagicMock()

        with patch.dict(os.environ, self._make_fake_bundle_env(), clear=False), \
             patch("scroll.build_oci_config", return_value={"tenancy": "ocid1.tenancy.oc1..faketenancy"}), \
             patch("oci.identity.IdentityClient", return_value=identity_client), \
             patch("oci.core.ComputeClient", return_value=compute_client), \
             patch("oci.core.VirtualNetworkClient", return_value=MagicMock()), \
             patch("scroll.discover_ubuntu_arm_image", return_value=("ocid1.img.1", "Ubuntu-24.04")), \
             patch("scroll.ensure_public_subnet", return_value="ocid1.subnet.1"), \
             patch("scroll.StatusPublisher", return_value=pub_mock), \
             patch("scroll.send_webhook_notification"), \
             patch("scroll.time.sleep"):
            rc = scroll.run(max_hours_override=0.1, mode="primary-only", strategy="direct")

        self.assertEqual(rc, 0)
        self.assertEqual(pub_mock.publish.call_args_list[-1].kwargs["state"], "FOUND")
        self.assertEqual(pub_mock.publish.call_args_list[-1].kwargs["run_attempts"], 2)

    def test_run_service_error_503_recovers_created_instance(self):
        identity_client = MagicMock()
        identity_client.list_availability_domains.return_value = SimpleNamespace(
            data=[SimpleNamespace(name="abc:US-ASHBURN-AD-1")]
        )
        created_inst = SimpleNamespace(
            id="ocid1.instance.oc1.iad.after503",
            shape="VM.Standard.A1.Flex",
            lifecycle_state="PROVISIONING",
            availability_domain="abc:US-ASHBURN-AD-1",
            shape_config=SimpleNamespace(ocpus=2.0, memory_in_gbs=12.0),
        )
        compute_client = MagicMock()
        compute_client.list_instances.side_effect = [
            SimpleNamespace(data=[], has_next_page=False, next_page=None),
            SimpleNamespace(data=[created_inst], has_next_page=False, next_page=None),
        ]
        compute_client.launch_instance.side_effect = oci.exceptions.ServiceError(
            503, "ServiceUnavailable", {}, "Gateway error"
        )
        pub_mock = MagicMock()

        with patch.dict(os.environ, self._make_fake_bundle_env(), clear=False), \
             patch("scroll.build_oci_config", return_value={"tenancy": "ocid1.tenancy.oc1..faketenancy"}), \
             patch("oci.identity.IdentityClient", return_value=identity_client), \
             patch("oci.core.ComputeClient", return_value=compute_client), \
             patch("oci.core.VirtualNetworkClient", return_value=MagicMock()), \
             patch("scroll.discover_ubuntu_arm_image", return_value=("ocid1.img.1", "Ubuntu-24.04")), \
             patch("scroll.ensure_public_subnet", return_value="ocid1.subnet.1"), \
             patch("scroll.StatusPublisher", return_value=pub_mock), \
             patch("scroll.send_webhook_notification") as webhook_mock:
            rc = scroll.run(max_hours_override=0.1, mode="cascade", strategy="direct")

        self.assertEqual(rc, 0)
        self.assertEqual(pub_mock.publish.call_args_list[-1].kwargs["state"], "FOUND")
        webhook_mock.assert_called_once()

    def test_run_hybrid_skips_partial_unsupported_tier_in_direct_probe(self):
        identity_client = MagicMock()
        identity_client.list_availability_domains.return_value = SimpleNamespace(
            data=[SimpleNamespace(name="abc:US-ASHBURN-AD-1")]
        )
        partial_rows = [
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=2.0, memory_in_gbs=12.0),
                availability_status="HARDWARE_NOT_SUPPORTED",
            ),
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=1.0, memory_in_gbs=6.0),
                availability_status="OUT_OF_HOST_CAPACITY",
            ),
            SimpleNamespace(
                instance_shape_config=SimpleNamespace(ocpus=1.0, memory_in_gbs=4.0),
                availability_status="OUT_OF_HOST_CAPACITY",
            ),
        ]
        compute_client = MagicMock()
        compute_client.list_instances.return_value = SimpleNamespace(data=[], has_next_page=False, next_page=None)
        compute_client.create_compute_capacity_report.return_value = SimpleNamespace(
            data=SimpleNamespace(shape_availabilities=partial_rows)
        )
        created_inst = SimpleNamespace(
            id="ocid1.instance.oc1.iad.partialprobe",
            availability_domain="abc:US-ASHBURN-AD-1",
        )
        compute_client.launch_instance.return_value = SimpleNamespace(data=created_inst)
        pub_mock = MagicMock()
        fake_now = [0.0]

        def fake_monotonic():
            return fake_now[0]

        def fake_sleep(secs):
            fake_now[0] += 60.0

        with patch.dict(os.environ, self._make_fake_bundle_env(), clear=False), \
             patch("scroll.build_oci_config", return_value={"tenancy": "ocid1.tenancy.oc1..faketenancy"}), \
             patch("oci.identity.IdentityClient", return_value=identity_client), \
             patch("oci.core.ComputeClient", return_value=compute_client), \
             patch("oci.core.VirtualNetworkClient", return_value=MagicMock()), \
             patch("scroll.discover_ubuntu_arm_image", return_value=("ocid1.img.1", "Ubuntu-24.04")), \
             patch("scroll.ensure_public_subnet", return_value="ocid1.subnet.1"), \
             patch("scroll.StatusPublisher", return_value=pub_mock), \
             patch("scroll.send_webhook_notification"), \
             patch("scroll.time.monotonic", side_effect=fake_monotonic), \
             patch("scroll.time.sleep", side_effect=fake_sleep):
            rc = scroll.run(max_hours_override=0.1, mode="cascade", strategy="hybrid")

        self.assertEqual(rc, 0)
        launched_ocpus = compute_client.launch_instance.call_args.args[0].shape_config.ocpus
        self.assertEqual(launched_ocpus, 1.0)

    def test_run_status_publisher_republishes_after_interval_and_throttles_flapping_429(self):
        identity_client = MagicMock()
        identity_client.list_availability_domains.return_value = SimpleNamespace(
            data=[SimpleNamespace(name="abc:US-ASHBURN-AD-1")]
        )
        compute_client = MagicMock()
        compute_client.list_instances.return_value = SimpleNamespace(data=[], has_next_page=False, next_page=None)
        compute_client.create_compute_capacity_report.side_effect = [
            oci.exceptions.ServiceError(429, "TooManyRequests", {}, "429 #1"),
            oci.exceptions.ServiceError(429, "TooManyRequests", {}, "429 #2"),
            oci.exceptions.ServiceError(429, "TooManyRequests", {}, "429 #3"),
            oci.exceptions.ServiceError(429, "TooManyRequests", {}, "429 #4"),
        ]
        pub_mock = MagicMock()
        fake_now = [0.0]

        def fake_monotonic():
            return fake_now[0]

        def fake_sleep(secs):
            fake_now[0] += 100.0

        with patch.dict(os.environ, self._make_fake_bundle_env(), clear=False), \
             patch("scroll.build_oci_config", return_value={"tenancy": "ocid1.tenancy.oc1..faketenancy"}), \
             patch("oci.identity.IdentityClient", return_value=identity_client), \
             patch("oci.core.ComputeClient", return_value=compute_client), \
             patch("oci.core.VirtualNetworkClient", return_value=MagicMock()), \
             patch("scroll.discover_ubuntu_arm_image", return_value=("ocid1.img.1", "Ubuntu-24.04")), \
             patch("scroll.ensure_public_subnet", return_value="ocid1.subnet.1"), \
             patch("scroll.StatusPublisher", return_value=pub_mock), \
             patch("scroll.time.monotonic", side_effect=fake_monotonic), \
             patch("scroll.time.sleep", side_effect=fake_sleep):
            # 0.1h = 360s -> attempts at t=0 (#1 forced), t=100 (#2 throttled), t=200 (#3 throttled), t=300 (#4 republished >=240s)
            rc = scroll.run(max_hours_override=0.1, mode="cascade", strategy="capacity-report")

        self.assertEqual(rc, 0)
        searching_attempts = [
            c.kwargs["run_attempts"]
            for c in pub_mock.publish.call_args_list
            if c.kwargs["state"] == "SEARCHING"
        ]
        self.assertEqual(searching_attempts, [0, 1, 4])


if __name__ == "__main__":
    unittest.main()
