"""Router checks never need a MySQL process, privileged files, or a network."""

import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

from themis.mysql.router import Backend, Router, RouterStatus

WRITER = Backend("one", False)
REPLICA = Backend("two", True)


class RouterTests(TestCase):
    def test_planned_change_requires_correct_names_and_roles(self):
        good = RouterStatus(True, True, WRITER, REPLICA, WRITER)
        good.verify("one", "two", require_secondary=True)
        for rw, ro, split in (
            (Backend("stale", False), REPLICA, REPLICA),
            (WRITER, Backend("other", True), WRITER),
            (WRITER, Backend("two", False), WRITER),
            (WRITER, WRITER, WRITER),
            (WRITER, REPLICA, Backend("other", True)),
            (Backend("one", True), REPLICA, REPLICA),
            (WRITER, REPLICA, None),
        ):
            with (
                self.subTest(rw=rw, ro=ro, split=split),
                self.assertRaises(RuntimeError),
            ):
                RouterStatus(True, True, rw, ro, split).verify(
                    "one", "two", require_secondary=True
                )

    def test_no_secondary_allows_only_the_verified_primary(self):
        fallback = RouterStatus(True, True, WRITER, WRITER, WRITER)
        fallback.verify("one", None, require_secondary=False)
        with self.assertRaises(ValueError):
            fallback.verify("one", None, require_secondary=True)
        with self.assertRaises(RuntimeError):
            fallback.verify("one", "two", require_secondary=False)
        with self.assertRaises(RuntimeError):
            RouterStatus(True, True, WRITER, REPLICA, WRITER).verify(
                "one", None, require_secondary=False
            )

    def test_authenticated_routes_and_private_or_invalid_metadata(self):
        def sample(argv, **options):
            if argv[0] == "/usr/bin/systemctl":
                return subprocess.CompletedProcess(argv, 0, "active")
            self.assertEqual(argv[1], "--defaults-file=/monitor.cnf")
            self.assertIn("--user=monitor", argv)
            self.assertIn("--host=127.0.0.1", argv)
            self.assertIn("--ssl-mode=REQUIRED", argv)
            self.assertTrue(argv[-1].startswith("SELECT "))
            self.assertIs(options["stderr"], subprocess.DEVNULL)
            read = "--port=6447" in argv
            return subprocess.CompletedProcess(
                argv,
                0,
                json.dumps(
                    {
                        "hostname": "two" if read else "one",
                        "read_only": int(read),
                        "super_read_only": int(read),
                    }
                ),
            )

        with (
            TemporaryDirectory() as directory,
            mock.patch("themis.mysql.router.subprocess.run", side_effect=sample),
        ):
            state = Path(directory) / "state.json"
            router = Router(Path("/monitor.cnf"), "monitor", 6446, 6447, 6450, state)
            self.assertTrue(router.status().healthy)
            state.write_text('{"metadata-cache":{"cluster-metadata-servers":[]}}')
            self.assertFalse(router.status().healthy)
            state.write_text('{"metadata-cache":{"cluster-metadata-servers":["db"]}}')
            router.status().verify("one", "two", require_secondary=True)

    def test_failed_clients_and_invalid_role_flags_fail_closed(self):
        router = Router(Path("/monitor.cnf"), "monitor", 6446, 6447, 6450)
        for result in (
            subprocess.TimeoutExpired("mysql", 2),
            subprocess.CompletedProcess([], 1, "private failure"),
            subprocess.CompletedProcess([], 0, "not json"),
            subprocess.CompletedProcess(
                [], 0, '{"hostname":"one","read_only":0,"super_read_only":1}'
            ),
        ):
            with mock.patch("themis.mysql.router.subprocess.run") as run:
                if isinstance(result, subprocess.TimeoutExpired):
                    run.side_effect = result
                else:
                    run.return_value = result
                status = router.status()
                self.assertIsNone(status.rw)
                self.assertFalse(status.healthy)
                self.assertNotIn("private failure", repr(status))
