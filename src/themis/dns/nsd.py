"""Validated, serial-coordinated CNAME updates to a local NSD zone include."""

import fcntl
import hashlib
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

_SERIAL = re.compile(r"(?m)^([ \t]*)([0-9]+)([ \t]*;[ \t]*serial[ \t]*)$")
_MODULUS = 1 << 32
_LABEL = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")


def _number(value):
    if isinstance(value, str) and value.isdecimal():
        value = int(value)
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 0 <= value < _MODULUS
    ):
        raise ValueError("expected an unsigned 32-bit SOA serial")
    return value


def converged_serial(values, records_changed):
    """Advance both peers together, including after a partially applied update."""
    if len(values) != 2:
        raise ValueError("expected exactly two authoritative serials")
    first, second = map(_number, values)
    if first == second:
        return (first + 1) % _MODULUS if records_changed else first
    # RFC 1982. At half-range the order is ambiguous. One step closer and
    # advancing the newer value would make it ambiguous to the older peer.
    distance = (second - first) % _MODULUS
    if abs(distance - _MODULUS // 2) <= 1:
        raise ValueError("ambiguous serial order or no shared advancing serial")
    newest = second if distance < _MODULUS // 2 else first
    return (newest + 1) % _MODULUS


def _name(value):
    if (
        not isinstance(value, str)
        or len(value) > 253
        or not all(_LABEL.fullmatch(label) for label in value.split("."))
    ):
        raise ValueError("invalid DNS name")
    return value


def render_cnames(aliases, ttl):
    """Use relative owners and absolute destinations. None removes an alias."""
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not 0 <= ttl < (1 << 31):
        raise ValueError("invalid DNS TTL")
    records = []
    for owner, target in aliases.items():
        _name(owner)
        if target is not None:
            if not isinstance(target, str):
                raise ValueError("invalid CNAME target")
            target = _name(target.removesuffix("."))
            records.append(f"{owner} {ttl} IN CNAME {target}.\n")
    return "".join(records)


def _atomic_write(path, content, mode=None):
    current = path.stat() if path.exists() else path.parent.stat()
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fchown(stream.fileno(), current.st_uid, current.st_gid)
            os.fchmod(
                stream.fileno(), mode if mode is not None else current.st_mode & 0o777
            )
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


@dataclass(frozen=True)
class ZoneFile:
    """One runtime include. The caller acknowledges a reload only after it succeeds."""

    name: str
    zone: Path
    records: Path
    applied: Path

    def _read(self):
        text = self.zone.read_text(encoding="utf-8")
        matches = _SERIAL.findall(text)
        if len(matches) != 1:
            raise ValueError("expected exactly one managed SOA serial")
        include = f"$INCLUDE {self.records}"
        if text.splitlines().count(include) != 1:
            raise ValueError("expected exactly one reference to the managed include")
        return text, _number(matches[0][1])

    def _state(self, desired, serial):
        state = {
            "records_sha256": hashlib.sha256(desired.encode()).hexdigest(),
            "serial": serial,
        }
        try:
            applied = json.loads(self.applied.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            applied = None
        return {**state, "reload_required": applied != state}

    def inspect(self, desired):
        """Return a read-only snapshot for choosing a common serial."""
        _, serial = self._read()
        same = (
            self.records.is_file()
            and self.records.read_text(encoding="utf-8") == desired
        )
        return {**self._state(desired, serial), "records_match": same}

    def _check(self, path):
        subprocess.run(
            ["/usr/sbin/nsd-checkzone", self.name, str(path)],
            check=True,
            capture_output=True,
            timeout=20,
        )

    def validate(self):
        """Check the managed layout and NSD syntax before changing service roles."""
        self._read()
        self._check(self.zone)

    def update(self, desired, *, expected_serial, target_serial):
        """Refuse stale plans. A retry after interruption can only move forward."""
        target = _number(target_serial)
        with self.records.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            zone, current = self._read()
            if current != _number(expected_serial):
                raise ValueError("zone serial changed since inspection")
            same = (
                self.records.is_file()
                and self.records.read_text(encoding="utf-8") == desired
            )
            if current == target and same:
                self._check(self.zone)
                return {**self._state(desired, current), "changed": False}
            if not 0 < (target - current) % _MODULUS < _MODULUS // 2:
                raise ValueError("changed records require an advancing SOA serial")

            updated = _SERIAL.sub(rf"\g<1>{target}\g<3>", zone, count=1)
            with tempfile.TemporaryDirectory(
                prefix="nsd-zone-", dir=self.zone.parent
            ) as directory:
                candidate_records = Path(directory) / "records"
                candidate_zone = Path(directory) / "zone"
                candidate_records.write_text(desired, encoding="utf-8")
                candidate_zone.write_text(
                    re.sub(
                        rf"(?m)^\$INCLUDE {re.escape(str(self.records))}$",
                        lambda _: f"$INCLUDE {candidate_records}",
                        updated,
                    ),
                    encoding="utf-8",
                )
                self._check(candidate_zone)
            # Replace the zone first. If interrupted, unmatched records force
            # another serial advance, even on the peer that already succeeded.
            _atomic_write(self.zone, updated)
            if not same:
                _atomic_write(self.records, desired, 0o640)
            self._check(self.zone)
            return {
                **self._state(desired, target),
                "changed": True,
                "reload_required": True,
            }
