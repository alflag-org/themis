# Themis

Themis is a Python library for service health checks and explicit database
operations. The application supplies inventory, credentials, policy, locks
and recovery procedures. Importing the library starts no background work.
No probe initiates a promotion.

## Install and develop

Install with `python -m pip install .` using Python 3.12 or newer. A sibling
application can use an editable install. Run `mise install`, `mise run setup`
and `mise run check` to lint, test and build both distributions.

## Inspect DNS and routing

```python
from themis.dns.probe import probe_soa, verify_cnames

zone = "example.test."
authorities = ["192.0.2.10", "192.0.2.11"]
serial = probe_soa(authorities[0], zone, recursive=False)
verify_cnames(
    authorities,
    zone,
    {"writer": "db-b.example.test.", "reader": None},
    recursive=False,
    serial=serial,
    timeout=10,
)
```

Use a separate deadline for recursive caches. A withdrawn alias requires
an authoritative negative response or its cached equivalent. The NSD
[zone editor](src/themis/dns/nsd.py) manages a dedicated CNAME include
and a zone with a single labeled SOA serial. Inspect both peers, compute
one serial with `converged_serial` and check each old serial under lock.
The caller reloads NSD and acknowledges the applied state after verification.
The editor requires Linux file locking and `nsd-checkzone`.

[Router](src/themis/mysql/router.py) uses the local MySQL client with
a protected option file and TLS. `Router.status().healthy` checks the
service and the write, read and split endpoints. Use `status.verify(primary,
secondary, require_secondary=True)` to compare backend hostnames and write
protection with the live topology. The caller decides whether a read fallback
to the writer is acceptable.

## Operate a two-member InnoDB ReplicaSet

Run the [ReplicaSet adapter](src/themis/mysql/replicaset.py) in a MySQL Shell
Python session. Supply the existing AdminAPI handle and a function that opens
a fresh authenticated SQL session for a given member. Themis closes each
inspection session.

```python
from themis.mysql.replicaset import Member, ReplicaSet

members = [
    Member("db-a", "db-a.example.test", 3306, 1),
    Member("db-b", "db-b.example.test", 3306, 2),
]
group = ReplicaSet(
    "example", members, admin=dba.get_replica_set(), connect=open_session
)
state = group.status()
plan = group.switchover("db-b", dry_run=True)
```

Hold an exclusive operation lock throughout the change and downstream
verification. Planned switches require a healthy pair. Emergency
`failover` requires the authorized target and the name of the externally
fenced former primary. The caller must isolate it independently and accept
possible loss of unreplicated transactions. A failed connection alone cannot
prove isolation. The library never powers off a host or rejoins a former writer.

Pass `dry_run=False` only after authorization. Both paths inspect live state
and use the [AdminAPI](https://dev.mysql.com/doc/dev/mysqlsh-api-python/8.4/classmysqlsh_1_1dba_1_1_replica_set.html)
dry run before a change. A retry for the verified current writer returns the
observed roles without promoting again. An exception after dispatch leaves the
outcome uncertain. Inspect the topology before retrying and reconcile downstream
records from the verified roles.
