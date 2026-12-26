"""Direct probes. Never let the system resolver choose a different peer."""

from time import monotonic, sleep

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype


class ProbeError(RuntimeError):
    """The requested peer did not provide the required DNS evidence."""


def _query(address, name, kind, recursive, timeout):
    query = dns.message.make_query(name, kind, flags=dns.flags.RD if recursive else 0)
    try:
        reply, _ = dns.query.udp_with_fallback(query, address, timeout=timeout)
    except (OSError, dns.exception.DNSException) as exc:
        raise ProbeError(f"DNS query for {name} failed on {address}") from exc
    if not reply.flags & (dns.flags.RA if recursive else dns.flags.AA):
        raise ProbeError(f"unexpected DNS server role on {address}")
    return reply


def _answer(reply, name, kind, address):
    matches = [rr for rr in reply.answer if rr.name == name and rr.rdtype == kind]
    if reply.rcode() != dns.rcode.NOERROR or len(matches) != 1 or len(matches[0]) != 1:
        raise ProbeError(
            f"missing or ambiguous {kind.name} answer for {name} on {address}"
        )
    return matches[0][0]


def probe_soa(address, zone, *, recursive, timeout=5):
    """Return the current SOA serial for an exact zone apex."""
    name = dns.name.from_text(zone)
    reply = _query(address, name, dns.rdatatype.SOA, recursive, timeout)
    return _answer(reply, name, dns.rdatatype.SOA, address).serial


def _check_alias(address, zone, owner, target, recursive, timeout):
    name = dns.name.from_text(owner, origin=zone)
    reply = _query(address, name, dns.rdatatype.CNAME, recursive, timeout)
    if target is None:
        # An empty answer or SERVFAIL is not evidence of withdrawal.
        negative = reply.rcode() == dns.rcode.NXDOMAIN and not reply.answer
        if not negative or not any(
            rr.name == zone and rr.rdtype == dns.rdatatype.SOA for rr in reply.authority
        ):
            raise ProbeError(f"missing proof of removal for {name} on {address}")
    elif _answer(
        reply, name, dns.rdatatype.CNAME, address
    ).target != dns.name.from_text(target):
        raise ProbeError(f"incorrect CNAME for {name} on {address}")


def verify_cnames(addresses, zone, aliases, *, recursive, serial=None, timeout):
    """Wait for every peer to serve the same records within a single time budget."""
    if (
        not addresses
        or not aliases
        or timeout <= 0
        or (not recursive and serial is None)
    ):
        raise ValueError(
            "expected DNS peers, records, a timeout and an authoritative serial"
        )
    origin = dns.name.from_text(zone)
    deadline = monotonic() + timeout

    def remaining():
        left = deadline - monotonic()
        if left <= 0:
            raise ProbeError("DNS convergence timed out")
        return min(3, left)

    while True:
        try:
            for peer in addresses:
                if (
                    not recursive
                    and probe_soa(peer, zone, recursive=False, timeout=remaining())
                    != serial
                ):
                    raise ProbeError(f"stale SOA serial for {zone} on {peer}")
                for owner, target in aliases.items():
                    _check_alias(peer, origin, owner, target, recursive, remaining())
            return
        except ProbeError as exc:
            left = deadline - monotonic()
            if left <= 0:
                raise
            sleep(min(3, left))
            if monotonic() >= deadline:
                raise ProbeError(f"DNS convergence timed out: {exc}") from exc
