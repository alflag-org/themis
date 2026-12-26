"""Inspect and change the primary of an expected two-member InnoDB ReplicaSet.

Supply a MySQL Shell ReplicaSet handle and a callable opening a fresh SQL session
for a Member. The caller owns credentials, operation locks and external fencing.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Member:
    name: str
    host: str
    port: int
    server_id: int

    @property
    def address(self):
        return f"{self.host}:{self.port}"

    def inspect(self, connect):
        """Read server identity, replication prerequisites and actual write protection."""
        try:
            session = connect(self)
        except Exception as error:
            # A rejected login or broken driver is not evidence of an offline node.
            if isinstance(error, (ConnectionError, TimeoutError)) or getattr(
                error, "code", None
            ) in (2002, 2003):
                return {"reachable": False, "readOnly": None, "superReadOnly": None}
            raise RuntimeError(f"Cannot verify MySQL server {self.name}") from None

        try:
            row = session.run_sql(
                "SELECT @@GLOBAL.read_only, @@GLOBAL.super_read_only, @@GLOBAL.server_id, "
                "@@GLOBAL.server_uuid, @@GLOBAL.binlog_format, @@GLOBAL.gtid_mode, "
                "@@GLOBAL.enforce_gtid_consistency, @@GLOBAL.log_replica_updates, "
                "@@GLOBAL.log_bin, @@GLOBAL.require_secure_transport"
            ).fetch_one()
        finally:
            session.close()
        if (
            int(row[2]) != self.server_id
            or not row[3]
            or (str(row[4]), str(row[5]), str(row[6])) != ("ROW", "ON", "ON")
            or (int(row[7]), int(row[8]), int(row[9])) != (1, 1, 1)
        ):
            raise RuntimeError(
                f"{self.name} failed ReplicaSet server identity or configuration checks"
            )
        return {
            "reachable": True,
            "readOnly": int(row[0]),
            "superReadOnly": int(row[1]),
            "serverUuid": row[3],
        }


class ReplicaSet:
    def __init__(self, name, members, *, admin, connect):
        members = tuple(members)
        if (
            not name
            or len(members) != 2
            or len({m.name.lower() for m in members}) != 2
            or len({m.address.lower() for m in members}) != 2
            or len({m.server_id for m in members}) != 2
            or any(
                not m.name or not m.host or not 0 < m.port <= 65535 or m.server_id <= 0
                for m in members
            )
        ):
            raise ValueError("Expected a named ReplicaSet with two distinct members")
        self.name = name
        self.members = {member.name: member for member in members}
        self.admin = admin
        self.connect = connect

    def topology(self):
        """Match metadata to expected endpoints, including a subset during bootstrap."""
        report = self.admin.status({"extended": 1})["replicaSet"]
        if report["name"] != self.name or report["type"] != "ASYNC":
            raise RuntimeError("Unexpected ReplicaSet identity")
        expected = {m.address.lower(): m for m in self.members.values()}
        topology = {}
        for key, details in report["topology"].items():
            endpoint = details["address"].lower()
            member = expected.get(endpoint)
            if member is None or member.name in topology:
                raise RuntimeError("Unexpected or duplicate ReplicaSet member")
            labels = {endpoint, member.name.lower()}
            if key.lower() not in labels or (
                details.get("label") and details["label"].lower() not in labels
            ):
                raise RuntimeError("ReplicaSet member label disagrees with endpoint")
            role = details["instanceRole"]
            if details["status"] == "INVALIDATED":
                if role is not None:
                    raise RuntimeError("Invalidated ReplicaSet member still has a role")
            elif role not in ("PRIMARY", "SECONDARY"):
                raise RuntimeError("Unexpected ReplicaSet member role")
            topology[member.name] = details
        if not topology:
            raise RuntimeError("Empty ReplicaSet topology")
        primaries = [
            name for name, m in topology.items() if m["instanceRole"] == "PRIMARY"
        ]
        if len(primaries) != 1:
            raise RuntimeError("Ambiguous ReplicaSet primary")
        if not report.get("primary") or report["primary"].lower() not in {
            primaries[0].lower(),
            self.members[primaries[0]].address.lower(),
        }:
            raise RuntimeError("ReplicaSet primary disagrees with member roles")
        return topology

    def status(self):
        """Report verified roles. An unavailable primary cannot be a writer."""
        topology = self.topology()
        if topology.keys() != self.members.keys():
            raise RuntimeError("ReplicaSet is missing an expected member")
        primary = secondary = ""
        rows = []
        for member in self.members.values():
            metadata = topology[member.name]
            role, status = metadata["instanceRole"], metadata["status"]
            observed = member.inspect(self.connect)
            if observed["reachable"]:
                if metadata.get("serverUuid") != observed["serverUuid"]:
                    raise RuntimeError(
                        f"{member.name} UUID disagrees with the ReplicaSet"
                    )
                writable = role == "PRIMARY" and status == "ONLINE"
                expected = 0 if writable else 1
                if (
                    observed["readOnly"] != expected
                    or observed["superReadOnly"] != expected
                    or (
                        status in ("ONLINE", "CONNECTING")
                        and metadata["mode"] != ("R/W" if writable else "R/O")
                    )
                ):
                    raise RuntimeError(f"{member.name} has incorrect write protection")
                if writable:
                    primary = member.name
                elif role == "SECONDARY" and status == "ONLINE":
                    secondary = member.name
            elif status == "ONLINE":
                raise RuntimeError(f"Unable to verify online member {member.name}")
            rows.append(
                {
                    "name": member.name,
                    "address": member.address,
                    "role": role,
                    "status": status,
                    **observed,
                }
            )
        return {
            "name": self.name,
            "members": rows,
            "primary": primary,
            "secondary": secondary,
            "healthy": bool(primary and secondary),
        }

    def switchover(self, target, *, dry_run, timeout=120):
        """Switch only a healthy pair, preserving the original primary as a replica."""
        return self._transition(target, dry_run, timeout, fenced_primary=None)

    def failover(
        self, target, *, authorized_target, fenced_primary, dry_run, timeout=120
    ):
        """Emergency promotion after the caller has fenced the named former primary."""
        if (
            authorized_target != target
            or fenced_primary not in self.members
            or fenced_primary == target
        ):
            raise ValueError(
                "Explicit target authorization and fencing of the other member are required"
            )
        return self._transition(target, dry_run, timeout, fenced_primary=fenced_primary)

    def _transition(self, target, dry_run, timeout, *, fenced_primary):
        if (
            target not in self.members
            or type(dry_run) is not bool
            or type(timeout) is not int
            or timeout <= 0
        ):
            raise ValueError(
                "Expected a known target, explicit dry-run mode and positive timeout"
            )
        address = self.members[target].address
        options = {"timeout": timeout}
        # MySQL Shell invalidates the old PRIMARY itself. Keep the strict default
        # for any additional errors it discovers on SECONDARY instances.
        promote = (
            self.admin.set_primary_instance
            if fenced_primary is None
            else self.admin.force_primary_instance
        )

        def inspect():
            state = self.status()
            if fenced_primary is None:
                if not state["healthy"]:
                    raise RuntimeError("Planned switchover requires a healthy pair")
                return state
            rows = {row["name"]: row for row in state["members"]}
            peer, candidate = rows[fenced_primary], rows[target]
            if peer["reachable"]:
                raise RuntimeError("The declared fenced member is reachable")
            if state["primary"] == target:
                if peer["status"] not in ("INVALIDATED", "UNREACHABLE"):
                    raise RuntimeError("Unexpected former primary state")
            elif (
                peer["role"] != "PRIMARY"
                or peer["status"] != "UNREACHABLE"
                or candidate["role"] != "SECONDARY"
                or candidate["status"] not in ("ONLINE", "CONNECTING")
                or not candidate["reachable"]
            ):
                raise RuntimeError(
                    "Expected an unreachable PRIMARY and a protected, reachable SECONDARY"
                )
            return state

        before = inspect()
        if before["primary"] == target:
            return {"changed": False, **before}
        promote(address, {**options, "dryRun": True})
        if dry_run:
            return {"changed": False, **before}
        # A prior attempt can finish while the caller is recovering an uncertain result.
        current = inspect()
        if current["primary"] == target:
            return {"changed": False, **current}
        promote(address, options)
        after = inspect()
        if after["primary"] != target:
            raise RuntimeError("The requested primary was not verified after promotion")
        return {"changed": True, **after}
