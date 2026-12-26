"""Exercise the boundaries around the only two primary-changing calls."""

from unittest import TestCase

from themis.mysql.replicaset import Member, ReplicaSet

ONE = Member("one", "one.test", 3306, 1)
TWO = Member("two", "two.test", 3306, 2)


class DBError(Exception):
    def __init__(self, code):
        self.code = code


class Session:
    def __init__(self, row):
        self.row = row

    def run_sql(self, query):
        return self

    def fetch_one(self):
        return self.row

    def close(self):
        pass


class Pair:
    """Small AdminAPI and SQL fixture with independent metadata and server states."""

    def __init__(self):
        self.writer = {
            "address": ONE.address,
            "instanceRole": "PRIMARY",
            "serverUuid": "uuid-one",
            "mode": "R/W",
            "status": "ONLINE",
        }
        self.replica = {
            "address": TWO.address,
            "instanceRole": "SECONDARY",
            "serverUuid": "uuid-two",
            "mode": "R/O",
            "status": "ONLINE",
        }
        self.report = {
            "name": "test",
            "type": "ASYNC",
            "primary": "one",
            "topology": {"one": self.writer, "two": self.replica},
        }
        self.rows = {
            ONE: [0, 0, 1, "uuid-one", "ROW", "ON", "ON", 1, 1, 1],
            TWO: [1, 1, 2, "uuid-two", "ROW", "ON", "ON", 1, 1, 1],
        }
        self.calls = []
        self.connection_error = 2003

    def status(self, options):
        return {"replicaSet": self.report}

    def connect(self, member):
        if member not in self.rows:
            raise DBError(self.connection_error)
        return Session(self.rows[member])

    def outage(self):
        self.writer.update(status="UNREACHABLE", mode=None)
        self.replica["status"] = "CONNECTING"
        self.rows.pop(ONE, None)

    def promote(self):
        self.report["primary"] = "two"
        self.replica.update(instanceRole="PRIMARY", status="ONLINE", mode="R/W")
        self.rows[TWO][:2] = [0, 0]
        if ONE in self.rows:
            self.writer.update(instanceRole="SECONDARY", mode="R/O")
            self.rows[ONE][:2] = [1, 1]
        else:
            self.writer.update(instanceRole=None, status="INVALIDATED")

    def set_primary_instance(self, address, options):
        self.calls.append(("switch", address, options))
        if not options.get("dryRun"):
            self.promote()

    def force_primary_instance(self, address, options):
        self.calls.append(("force", address, options))
        if not options.get("dryRun"):
            self.promote()


class ReplicaSetTests(TestCase):
    def setUp(self):
        self.pair = Pair()
        self.group = ReplicaSet(
            "test", [ONE, TWO], admin=self.pair, connect=self.pair.connect
        )

    def force(self, *, authorized="two", fenced="one", dry_run=False):
        return self.group.failover(
            "two", authorized_target=authorized, fenced_primary=fenced, dry_run=dry_run
        )

    def test_switchover_previews_verifies_and_resumes_without_repeating(self):
        result = self.group.switchover("two", dry_run=False)
        self.assertEqual((result["primary"], result["secondary"]), ("two", "one"))
        self.assertTrue(result["healthy"] and result["changed"])
        self.assertFalse(self.group.switchover("two", dry_run=False)["changed"])
        self.assertEqual(
            self.pair.calls,
            [
                ("switch", TWO.address, {"timeout": 120, "dryRun": True}),
                ("switch", TWO.address, {"timeout": 120}),
            ],
        )

    def test_failed_primary_is_not_a_writer_and_forced_recovery_can_resume(self):
        self.pair.outage()
        state = self.group.status()
        self.assertEqual((state["primary"], state["secondary"]), ("", ""))
        self.assertFalse(state["healthy"])
        with self.assertRaises(RuntimeError):
            self.group.switchover("two", dry_run=False)
        self.assertFalse(self.force(dry_run=True)["changed"])
        self.assertEqual(len(self.pair.calls), 1)
        self.assertTrue(self.pair.calls[0][2]["dryRun"])
        self.pair.calls.clear()
        result = self.force()
        self.assertEqual((result["primary"], result["secondary"]), ("two", ""))
        self.assertTrue(result["changed"])
        self.assertFalse(result["healthy"])
        self.assertFalse(self.force()["changed"])
        self.assertEqual(
            self.pair.calls,
            [
                (
                    "force",
                    TWO.address,
                    {"timeout": 120, "dryRun": True},
                ),
                (
                    "force",
                    TWO.address,
                    {"timeout": 120},
                ),
            ],
        )

    def test_unauthorized_or_ambiguous_failover_never_reaches_adminapi(self):
        with self.assertRaises(RuntimeError):
            self.force()
        self.pair.outage()
        for authorized, fenced in (
            ("one", "one"),
            ("two", "two"),
            ("two", ""),
            ("two", "other"),
        ):
            with (
                self.subTest(authorized=authorized, fenced=fenced),
                self.assertRaises(ValueError),
            ):
                self.force(authorized=authorized, fenced=fenced)
        for status in ("UNREACHABLE", "INVALIDATED", "ERROR", "OFFLINE"):
            self.pair.replica["status"] = status
            with self.subTest(status=status), self.assertRaises(RuntimeError):
                self.force()
        self.pair.replica.update(status="ONLINE", instanceRole="PRIMARY")
        with self.assertRaises(RuntimeError):
            self.force()
        self.assertFalse(self.pair.calls)

    def test_fenced_member_must_actually_be_unreachable_from_the_operator(self):
        self.pair.writer["status"] = "UNREACHABLE"
        self.pair.rows[ONE][:2] = [1, 1]
        with self.assertRaisesRegex(RuntimeError, "reachable"):
            self.force()
        self.assertFalse(self.pair.calls)

    def test_failed_login_is_not_evidence_of_an_outage(self):
        self.pair.outage()
        self.pair.connection_error = 1045
        with self.assertRaisesRegex(RuntimeError, "Cannot verify"):
            self.force()
        self.assertFalse(self.pair.calls)

    def test_unknown_target_or_incorrect_identity_cannot_be_promoted(self):
        with self.assertRaises(ValueError):
            self.group.switchover("other", dry_run=False)
        self.pair.outage()
        self.pair.report["name"] = "other"
        with self.assertRaises(RuntimeError):
            self.force()
        self.pair.report["name"] = "test"
        for bad in (
            {"address": "wrong:3306"},
            {"address": "two.test:4040"},
            {"serverUuid": "other-uuid"},
            {"label": "one"},
            {"mode": "R/W"},
        ):
            with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                self.pair.report["topology"]["two"] = {**self.pair.replica, **bad}
                self.force()
        self.pair.report["topology"]["two"] = self.pair.replica
        self.pair.rows[TWO][2] = 3
        with self.assertRaises(RuntimeError):
            self.force()
        self.pair.rows[TWO][2] = 2
        del self.pair.report["topology"]["one"]
        with self.assertRaises(RuntimeError):
            self.force()
        self.assertFalse(self.pair.calls)

    def test_write_protection_applies_to_both_transitions(self):
        self.pair.rows[TWO][1] = 0
        with self.assertRaisesRegex(RuntimeError, "write protection"):
            self.group.switchover("two", dry_run=False)
        self.pair.outage()
        with self.assertRaisesRegex(RuntimeError, "write protection"):
            self.force()
        self.assertFalse(self.pair.calls)

    def test_metadata_drift_during_dry_run_prevents_mutation(self):
        def preview(address, options):
            self.assertTrue(options["dryRun"])
            self.pair.report["primary"] = TWO.address

        self.pair.set_primary_instance = preview
        with self.assertRaisesRegex(RuntimeError, "disagrees"):
            self.group.switchover("two", dry_run=False)

    def test_writable_target_is_verified_again_even_after_adminapi_returned(self):
        def broken():
            self.pair.report["primary"] = TWO.address
            self.pair.replica.update(
                instanceRole="PRIMARY", status="ONLINE", mode="R/W"
            )
            self.pair.writer.update(instanceRole=None, status="INVALIDATED")

        self.pair.outage()
        self.pair.promote = broken
        with self.assertRaisesRegex(RuntimeError, "write protection"):
            self.force()
        self.assertEqual(len(self.pair.calls), 2)
