# nanoSUITE global status contract

## Authority

The public status file is:

```text
/data/nanosuite/status.bin
```

It represents the **combined suite**, not only Firewall.

The Firewall component may keep a private internal status under `/data/nanosuite/firewall/status.bin`; consumers should use the root nanoSUITE status for overall health.

## Wire format

Schema 1 is exactly **80 bytes**, little-endian for integer fields.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | magic `NSU1` |
| 4 | 2 | schema version |
| 6 | 2 | wire size |
| 8 | 8 | boot seconds |
| 16 | 8 | boot microseconds |
| 24 | 4 | writer PID |
| 28 | 1 | global state |
| 29 | 1 | Firewall controller state |
| 30 | 1 | Firewall assurance |
| 31 | 1 | DNS state |
| 32 | 8 | monotonic milliseconds |
| 40 | 8 | sequence |
| 48 | 4 | heartbeat milliseconds |
| 52 | 4 | flags |
| 56 | 8 | DNS query count |
| 64 | 8 | DNS local-response count |
| 72 | 4 | reserved, zero |
| 76 | 4 | CRC32 over bytes 0..75 |

## Global states

- `STARTING`
- `VERIFIED`
- `DEGRADED_DNS`
- `DEGRADED_FIREWALL`
- `COMPROMISED`

`VERIFIED` requires a verified Firewall state with a non-zero assurance and DNS either disabled by configuration or independently verified. A Firewall or DNS compromise takes precedence over degraded states and forces global `COMPROMISED`.

## Firewall assurance

The byte preserves the nanoFIREWALL assurance vocabulary:

- 0 — none;
- 1 — route isolation v1;
- 2 — packet filter v1;
- 3 — native selective v1.

DNS health can never create or upgrade Firewall assurance.

## DNS states

- 0 — disabled;
- 1 — verified;
- 2 — degraded/retrying;
- 3 — compromised.

A verified DNS state requires the requested profile to be loaded (not the compiled fallback), the worker alive and the IPv4 listener active. A missing/rejected profile remains `DEGRADED` while the mandatory compiled policy stays protective and the supervisor retries. This is a component-readiness statement, not an attestation of the console's DNS settings: schema v1 cannot prove that the PS5 system resolver points to `127.0.0.1`, nor that all software uses the system resolver.

Worker/listener flags and DNS counters are published whenever the engine status is readable, even while degraded. This lets a consumer distinguish a dead/unbound DNS component from an active compiled-policy fallback. `DNS_CONFIG_FALLBACK` is only valid with DNS state `DEGRADED`; it can never accompany DNS `VERIFIED`.

## Flags

- bit 0 — DNS enabled;
- bit 1 — DNS worker alive;
- bit 2 — IPv4 listener active;
- bit 3 — IPv6 listener active;
- bit 4 — requested DNS config/profile is unavailable or rejected and the compiled mandatory fallback is the active policy.

Schema v1 rejects every unknown flag bit. DNS `VERIFIED` is only semantically valid when both the worker-alive and IPv4-listener flags are present, and no DNS runtime flag is valid while DNS is disabled.

## Publication

The record is encoded with zeroed reserved bytes and CRC32, written to a unique temporary file in `/data/nanosuite`, file-fsynced and atomically renamed to `status.bin`. nanoSUITE also fsyncs the containing directory when the filesystem supports that operation; explicit `EINVAL` / `ENOTSUP` / `EOPNOTSUPP` directory-sync responses are treated as a filesystem capability boundary, while real I/O errors remain failures.

Before shared SceNet is opened, startup removes any stale global `status.bin` and requires that namespace clear to succeed. A publication error likewise attempts to remove the potentially stale public status. If that removal cannot be proven, the global-status lifecycle is latched **UNSAFE**, the runtime stops normal progress and network restoration is retained fail-closed rather than reopening the network under an ambiguous public status.

On clean shutdown the status is removed, with success required, after updater/DNS drain and before native network teardown. Terminal abnormal paths controlled by nanoSUITE also attempt the checked removal before any independently safe restoration. The same combined status publisher is used by the packet runtime and the `no_internet` route-isolation fallback.

## Validation guidance

A consumer should reject:

- wrong magic/version/size;
- CRC failure;
- impossible state/flag combinations, including unknown schema-v1 flag bits;
- a record from another boot;
- dead writer PID;
- replayed/non-increasing sequence;
- monotonic timestamp in the future;
- heartbeat older than its accepted age budget.

The repository unit tests cover wire semantics, CRC and real atomic file publication.
