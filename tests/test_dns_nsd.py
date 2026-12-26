import json
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from themis.dns.nsd import ZoneFile, converged_serial, render_cnames


class TestRecords(TestCase):
    def test_absolute_targets_and_omitted_alias(self):
        self.assertEqual(
            render_cnames({"api": "one.test", "web": "two.test.", "old": None}, 120),
            "api 120 IN CNAME one.test.\nweb 120 IN CNAME two.test.\n",
        )

    def test_reject_invalid_records(self):
        for aliases in (
            {"app": "example.test.\nextra"},
            {"app.": "one.test"},
            {"app": ""},
        ):
            with self.subTest(aliases=aliases), self.assertRaises(ValueError):
                render_cnames(aliases, 20)

    def test_serial_advances_both_peers_across_wrap(self):
        self.assertEqual(converged_serial([20, 20], False), 20)
        self.assertEqual(converged_serial([20, 20], True), 21)
        self.assertEqual(converged_serial([4294967295, 4294967295], True), 0)
        self.assertEqual(converged_serial([4294967295, 1], False), 2)
        self.assertEqual(converged_serial([1, 4294967295], False), 2)

    def test_reject_no_shared_advance_or_invalid_serial(self):
        for values in (
            [0, 2147483648],
            [0, 2147483647],
            [4294967296, 1],
            [True, 1],
            [1],
        ):
            with self.subTest(values=values), self.assertRaises(ValueError):
                converged_serial(values, True)


class TestZoneFile(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.zone = ZoneFile(
            "test", root / "zone", root / "roles.zone", root / "applied.json"
        )
        self.zone.zone.write_text(f"  9 ; serial\n$INCLUDE {self.zone.records}\n")
        self.zone.records.write_text("; initial\n")
        self.desired = render_cnames({"api": "one.test"}, 45)
        checker = patch("subprocess.run")
        self.check = checker.start()
        self.addCleanup(checker.stop)

    def update(self, current, target):
        return self.zone.update(
            self.desired, expected_serial=current, target_serial=target
        )

    def test_inspection_is_read_only_and_unchanged_state_still_needs_reload_until_acknowledged(
        self,
    ):
        snapshot = self.zone.inspect(self.desired)
        self.assertFalse(snapshot["records_match"])
        self.assertEqual(len(list(self.zone.zone.parent.iterdir())), 2)
        first = self.update(snapshot["serial"], 10)
        self.assertTrue(first["changed"])
        self.assertEqual(self.zone.records.read_text(), self.desired)
        self.assertIn("  10 ; serial", self.zone.zone.read_text())
        self.assertTrue(self.update(10, 10)["reload_required"])
        self.zone.applied.write_text(
            json.dumps({"serial": 10, "records_sha256": first["records_sha256"]})
        )
        result = self.update(10, 10)
        self.assertFalse(result["changed"])
        self.assertFalse(result["reload_required"])

    def test_rejects_stale_inspection_or_non_advancing_update(self):
        for current, target in ((8, 10), (9, 9), (9, 8)):
            with (
                self.subTest(current=current, target=target),
                self.assertRaises(ValueError),
            ):
                self.update(current, target)
        self.assertEqual(self.zone.inspect(self.desired)["serial"], 9)
        self.assertEqual(self.zone.records.read_text(), "; initial\n")

    def test_invalid_candidate_leaves_live_files_untouched(self):
        def reject(command, **kwargs):
            candidate = Path(command[-1]).read_text()
            self.assertIn("10 ; serial", candidate)
            records = Path(candidate.split("$INCLUDE ")[1].strip())
            self.assertEqual(records.read_text(), self.desired)
            raise subprocess.CalledProcessError(1, command)

        self.check.side_effect = reject
        with self.assertRaises(subprocess.CalledProcessError):
            self.update(9, 10)
        self.assertEqual(self.zone.inspect(self.desired)["serial"], 9)
        self.assertEqual(self.zone.records.read_text(), "; initial\n")

    def test_retry_after_interrupted_record_write_uses_a_new_shared_serial(self):
        replace = os.replace

        def interrupt(source, target):
            if target == self.zone.records:
                raise OSError("interrupted")
            replace(source, target)

        with patch("os.replace", interrupt), self.assertRaises(OSError):
            self.update(9, 10)
        current = self.zone.inspect(self.desired)
        self.assertEqual(current["serial"], 10)
        self.assertFalse(current["records_match"])
        target = converged_serial([current["serial"], 9], True)
        self.assertEqual(target, 11)
        self.assertTrue(self.update(10, target)["reload_required"])
        self.assertEqual(self.zone.records.read_text(), self.desired)
