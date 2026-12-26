"""Read-only observations of a client-local MySQL Router."""

import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Backend:
    hostname: str
    read_only: bool


@dataclass(frozen=True)
class RouterStatus:
    service: bool
    metadata_cache: bool
    rw: Backend | None
    ro: Backend | None
    split: Backend | None

    @property
    def healthy(self) -> bool:
        """Check the three routes without guessing the current primary by name."""
        if (
            not self.service
            or not self.metadata_cache
            or not self.rw
            or self.rw.read_only
        ):
            return False
        # The read endpoint may fall back to the primary when no replica is available.
        for backend in (self.ro, self.split):
            if not backend or backend.read_only != (
                backend.hostname != self.rw.hostname
            ):
                return False
        return True

    def verify(
        self, primary: str, secondary: str | None, *, require_secondary: bool
    ) -> None:
        """Check the observed endpoints against a freshly observed ReplicaSet."""
        if not primary or primary == secondary or (require_secondary and not secondary):
            raise ValueError("invalid expected Router topology")
        if not self.healthy or self.rw.hostname != primary:
            raise RuntimeError(
                "Router is unavailable or has the wrong writable backend"
            )
        # A published secondary must actually serve the read route, even
        # during emergency recovery. Fallback is only valid without one.
        if self.ro.hostname != (secondary or primary):
            raise RuntimeError("unexpected Router read backend")
        if self.split.hostname not in (primary, secondary):
            raise RuntimeError("unexpected Router split backend")


def _run(*args: str) -> str:
    # Ignore inherited client settings and never pass through diagnostics or credentials.
    try:
        result = subprocess.run(
            args,
            env={"HOME": "/nonexistent", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def _metadata_available(path: Path | None) -> bool:
    # Router bootstrap files may be private. A successful RW metadata route
    # already confirms routing, but an explicitly empty server list is unhealthy.
    if path is None:
        return True
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except OSError:
        return True
    except ValueError:
        return False
    if not isinstance(state, dict):
        return False
    cache = state.get("metadata-cache")
    servers = cache.get("cluster-metadata-servers") if isinstance(cache, dict) else None
    return isinstance(servers, list) and bool(servers)


@dataclass(frozen=True)
class Router:
    defaults_file: Path
    user: str
    rw_port: int
    ro_port: int
    split_port: int
    state_file: Path | None = None

    def _query(self, port: int) -> Backend | None:
        result = _run(
            "/usr/bin/mysql",
            f"--defaults-file={self.defaults_file}",
            "--no-login-paths",
            f"--user={self.user}",
            "--protocol=TCP",
            "--host=127.0.0.1",
            f"--port={port}",
            "--ssl-mode=REQUIRED",
            "--connect-timeout=2",
            "--batch",
            "--raw",
            "--skip-column-names",
            "--execute",
            "SELECT JSON_OBJECT('hostname', @@hostname, 'read_only', @@GLOBAL.read_only,"
            " 'super_read_only', @@GLOBAL.super_read_only)",
        )
        try:
            row = json.loads(result)
            host, ro, protected = (
                row["hostname"],
                row["read_only"],
                row["super_read_only"],
            )
        except (ValueError, TypeError, KeyError):
            return None
        if not isinstance(host, str) or not host.strip():
            return None
        if ro not in (0, 1) or protected != ro:
            return None
        return Backend(host, bool(ro))

    def status(self) -> RouterStatus:
        # Bound the whole sample even if all three local listeners are stalled.
        with ThreadPoolExecutor(max_workers=4) as pool:
            service = pool.submit(
                _run, "/usr/bin/systemctl", "is-active", "mysqlrouter.service"
            )
            rw, ro, split = pool.map(
                self._query, (self.rw_port, self.ro_port, self.split_port)
            )
        return RouterStatus(
            service.result() == "active",
            bool(rw) and _metadata_available(self.state_file),
            rw,
            ro,
            split,
        )
