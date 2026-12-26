from unittest import TestCase
from unittest.mock import patch

import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rrset

from themis.dns.probe import ProbeError, probe_soa, verify_cnames


def soa(name="example.test."):
    return dns.rrset.from_text(
        name, 60, "IN", "SOA", "ns.test. hostmaster.test. 42 2 3 4 5"
    )


def response(query, address, timeout):
    recursive = bool(query.flags & dns.flags.RD)
    reply = dns.message.make_response(query, recursion_available=recursive)
    if not recursive:
        reply.flags |= dns.flags.AA
    name = query.question[0].name
    if str(name) == "example.test.":
        reply.answer.append(soa())
    elif str(name) == "retired.example.test.":
        reply.set_rcode(dns.rcode.NXDOMAIN)
        reply.authority.append(soa())
    else:
        reply.answer.append(dns.rrset.from_text(name, 60, "IN", "CNAME", "one.test."))
    return reply, False


class TestProbe(TestCase):
    peers = ["192.0.2.21", "192.0.2.22"]
    aliases = {"active": "one.test", "retired": None}

    def test_direct_soa_requires_expected_zone_role_and_rcode(self):
        for result in ("valid", "servfail", "wrong-zone", "missing-ra"):

            def answer(query, server, timeout, result=result):
                self.assertEqual(server, self.peers[0])
                self.assertTrue(query.flags & dns.flags.RD)
                reply = dns.message.make_response(
                    query, recursion_available=result != "missing-ra"
                )
                if result == "servfail":
                    reply.set_rcode(dns.rcode.SERVFAIL)
                reply.answer.append(
                    soa("wrong.test.") if result == "wrong-zone" else soa()
                )
                return reply, False

            with (
                self.subTest(result=result),
                patch.object(dns.query, "udp_with_fallback", answer),
            ):
                if result == "valid":
                    self.assertEqual(
                        probe_soa(self.peers[0], "example.test.", recursive=True), 42
                    )
                else:
                    with self.assertRaises(ProbeError):
                        probe_soa(self.peers[0], "example.test.", recursive=True)

    def test_checks_both_authorities_including_withdrawn_alias(self):
        with patch.object(
            dns.query, "udp_with_fallback", side_effect=response
        ) as query:
            verify_cnames(
                self.peers,
                "example.test",
                self.aliases,
                recursive=False,
                serial=42,
                timeout=15,
            )
        self.assertEqual(
            [call.args[1] for call in query.call_args_list],
            [self.peers[0]] * 3 + [self.peers[1]] * 3,
        )
        self.assertFalse(
            any(call.args[0].flags & dns.flags.RD for call in query.call_args_list)
        )

    def test_retry_stale_recursive_cache_on_second_peer(self):
        stale = True

        def answer(query, address, timeout):
            nonlocal stale
            self.assertTrue(query.flags & dns.flags.RD)
            reply, _ = response(query, address, timeout)
            if stale and address == self.peers[1]:
                stale = False
                reply.answer[:] = [
                    dns.rrset.from_text(
                        query.question[0].name, 1, "IN", "CNAME", "old.test."
                    )
                ]
            return reply, False

        with (
            patch.object(dns.query, "udp_with_fallback", answer),
            patch("themis.dns.probe.sleep") as sleep,
        ):
            verify_cnames(
                self.peers, "example.test", self.aliases, recursive=True, timeout=330
            )
        sleep.assert_called_once()

    def test_deadline_rejects_wrong_serial_target_and_unproven_withdrawal(self):
        for result in (
            "serial",
            "target",
            "servfail",
            "no-soa",
            "wrong-zone",
            "still-present",
            "no-aa",
        ):

            def answer(query, address, timeout, result=result):
                reply, _ = response(query, address, timeout)
                if address == self.peers[1]:
                    if result == "no-aa":
                        reply.flags &= ~dns.flags.AA
                    if (
                        result == "target"
                        and str(query.question[0].name) == "active.example.test."
                    ):
                        reply.answer[:] = [
                            dns.rrset.from_text(
                                query.question[0].name, 60, "IN", "CNAME", "old.test."
                            )
                        ]
                    if reply.rcode() == dns.rcode.NXDOMAIN:
                        if result == "servfail":
                            reply.set_rcode(dns.rcode.SERVFAIL)
                        if result == "no-soa":
                            reply.authority.clear()
                        if result == "wrong-zone":
                            reply.authority[:] = [soa("wrong.test.")]
                        if result == "still-present":
                            reply.set_rcode(dns.rcode.NOERROR)
                            reply.answer.append(
                                dns.rrset.from_text(
                                    query.question[0].name,
                                    60,
                                    "IN",
                                    "CNAME",
                                    "old.test.",
                                )
                            )
                return reply, False

            with (
                self.subTest(result=result),
                patch.object(dns.query, "udp_with_fallback", answer),
                patch("themis.dns.probe.monotonic", return_value=0) as clock,
                patch(
                    "themis.dns.probe.sleep",
                    side_effect=lambda seconds: setattr(clock, "return_value", seconds),
                ),
                self.assertRaisesRegex(ProbeError, "timed out"),
            ):
                verify_cnames(
                    self.peers,
                    "example.test",
                    self.aliases,
                    recursive=False,
                    serial=41 if result == "serial" else 42,
                    timeout=1,
                )
