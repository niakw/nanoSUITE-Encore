# nanoSUITE Encore architecture

## Design choice

nanoSUITE does **not** reimplement the validated Firewall algorithms. The build checks out the exact validated nanoFIREWALL v0.1.1 runtime and applies a deterministic integration transform.

This minimizes change in the highest-risk code: route ownership, native selective enforcement, IPFW state and recovery remain the parent implementation. nanoSUITE replaces process-level ownership and adds the extracted DNS engine.

## Process layout

```text
runtime_main (validated Firewall orchestration, transformed)
  |
  +-- global suite config / status / identity
  |
  +-- suite_scenet_ps5
  |     +-- one dlopen(libSceNet)
  |     +-- one sceNetInit
  |     +-- one 64 KiB sceNetPoolCreate("nanosuite")
  |     +-- client leases
  |     +-- pool destroy after last client
  |     +-- one sceNetTerm
  |
  +-- Firewall backends
  |     +-- route containment lease
  |     +-- native selective lease
  |     +-- dump observer lease
  |     +-- qualified Sony adapter lease
  |     +-- startup HTTPS updater lease
  |
  +-- DNS supervisor
        +-- sole DNS SceNet lease owner
        +-- bridge start/retry/stop
        +-- DNS worker thread
        +-- dns_config
        +-- dns_policy
        +-- dns_wire
        +-- dns_request
        +-- dns_upstream
```

With integrated DNS enabled, nanoSUITE also preserves the validated lifecycle raw-value contract from both parents on 13.60: the shared `sceNetInit` must return raw `0`, and DNS registers raw `0` as the required final `sceNetTerm` value before Firewall runtime admission. A mismatch is rejected before route/IPFW mutation; if cleanup itself becomes ambiguous, the singleton remains held until process death.

The pool size remains exactly 64 KiB because that is the nanoDNS 13.60 source/console requirement. The integrated Firewall HTTPS transport creates no second SceNet pool; it uses BSD sockets and the system resolver under the same process-level SceNet lifecycle. nanoSUITE therefore does not guess a larger pool size before hardware evidence. Console qualification must explicitly exercise the DNS listeners and the optional HTTPS updater concurrently and prove that the shared 64 KiB pool remains sufficient.

## Legacy resident admission

Before opening the suite log or touching configuration/network state, nanoSUITE checks the standalone parent lock files:

- `/data/nanofirewall/nanofirewall.lock`;
- `/data/nanodns/resident.lock`.

The guard opens an existing lock file with `O_NOFOLLOW` and uses `F_GETLK` to query whether a conflicting write lock is held. It never uses `O_CREAT`, `F_SETLK`, unlink or forced process replacement. A missing file or an unlocked stale single-link regular file is clear. A live conflicting lock is `ACTIVE`; unsafe metadata, symlinks, hard links or an unreadable/unqueryable lock are `UNPROVEN`. Both non-clear states refuse startup before AuthID, shared SceNet, DNS, routes or IPFW.

The same probe is repeated from both active runtime families. A late conflict on the packet path changes the packet result to `COMPROMISED`, publishes that state and enters the parent's fault-retention shutdown. On the route-isolation fallback it sets a dedicated legacy-conflict latch and returns before both `nf_runtime_restore()` and `nf_sony_adapter_close()`, retaining route isolation **and** the Sony shared-SceNet lease instead of racing another network owner or terminating the shared network context underneath retained route state.

The same Sony-lease retention rule applies when `nf_runtime_restore()` itself fails for any reason: the route runtime returns immediately before adapter close. The top-level shared owner therefore still sees an active client and refuses final SceNet termination.

## Process credential boundary

The standalone nanoDNS code can rewrite its process AuthID to `0x4801000000000013`. nanoSUITE does not inherit that behavior because the integrated process also owns the Firewall runtime. The suite reads the current AuthID from the pinned SDK for diagnostics only and never calls `kernel_set_ucred_authid`.

The AuthID observation is **not DNS admission authority**. nanoSUITE preserves the exact process identity supplied by the loader, acquires the DNS shared-SceNet lease, and lets the actual IPv4 loopback listener/bind path prove capability. A different or unreadable AuthID is therefore logged but does not artificially disable a resolver that can genuinely bind and operate.

## SceNet ownership

The standalone parents both interact with networking lifecycle. In nanoSUITE, only `suite_scenet_ps5` owns process-level Init/Term.

The owner also creates one 64 KiB SceNet pool because the validated nanoDNS 13.60 runtime requires that pool before opening its sockets.

Client leases are counted independently. This includes the startup-only Firewall HTTPS updater: it acquires a lease before its worker thread is created and releases it only after that worker has completed and been joined. If that release is ambiguous, the ownership compromise is latched and the release is never retried in-process. If the SDK resolver stalls, the lease is intentionally retained until process exit. Final pool destruction and Term are refused while any client remains.

If pool destruction, final Term or aggregate lease accounting is ambiguous, the owner latches that terminal failure, reports it, and refuses every later cleanup attempt in the same process rather than clearing or retrying the state. Terminal fail-closed exits also retain the suite singleton lock until `_exit`, so a second nanoSUITE process cannot enter while the first process still owns ambiguous native SceNet or retained network state.

## DNS supervisor and runtime paths

The suite-level DNS supervisor is the single ownership boundary around the reusable DNS bridge. It acquires the DNS SceNet client lease before bridge start/tick, stops and destroys the bridge before releasing that lease, and retains the lease marker if release cannot be proven.

Both enforcement paths use this same supervisor:

- packet/IPFW + native-selective modes;
- the `no_internet` default-route-isolation fallback used when packet filtering is not admitted.

The standalone Firewall `observe` mode is deliberately not accepted by nanoSUITE strict yet, because it bypasses these integrated lifecycle and global-status contracts.

## DNS isolation from Firewall reconciliation

The DNS worker owns only DNS listener/upstream sockets and read-only policy/config state.

It does **not** own:

- signals;
- singleton lock;
- process label;
- SceNet Init/Term;
- SceNet pool lifecycle;
- Firewall routes;
- IPFW state;
- global status publication.

Upstream waits are bounded and sliced. A slow resolver therefore does not block the main Firewall reconciliation loop.

## Policy precedence

For each DNS request:

1. parse exactly one valid IN question;
2. mandatory compiled policy;
3. configurable exception;
4. configurable dynamic override;
5. upstream resolver failover;
6. SERVFAIL if no validated upstream response is available.

Mandatory rules can never fall through to upstream resolution. Responses from upstreams are rejected if identity does not match the query or if protected names appear through relevant DNS alias/name records.

## Configuration projection

`/data/nanosuite/nanosuite.ini` is the authoritative control configuration.

At startup it is strictly parsed and projected atomically to the pinned Firewall parser format under `/data/nanosuite/firewall/nanofirewall.ini`.

The large DNS policy stays in `nanodns4096.ini`. Its standard 1,719 mandatory entries are already compiled into the ELF, so exact duplicate 0.0.0.0 rules are not allocated again dynamically.

The integrated DNS parser is deliberately stricter than a permissive standalone INI reader: listener addresses must remain loopback-only, known network settings are validated rather than silently replaced, embedded NUL/trailing malformed section data is rejected, and upstream attempts are bounded to 50–2000 ms. A rejected profile activates only the compiled mandatory fallback and therefore remains `DEGRADED`.

## Status

The public global status is `/data/nanosuite/status.bin`.

It is an 80-byte fixed wire record with:

- magic/schema/size;
- boot identity;
- writer PID;
- global suite state;
- Firewall controller state;
- Firewall assurance kind;
- DNS state;
- monotonic timestamp;
- sequence;
- heartbeat;
- DNS runtime flags;
- DNS query/local-response counters;
- CRC32.

Publication is temp-file + file fsync + atomic rename. The runtime also fsyncs the containing directory when that operation is supported; explicit `EINVAL`/`ENOTSUP`/`EOPNOTSUPP` directory-sync responses are treated as a filesystem capability boundary rather than a network-safety failure. Shutdown still requires namespace removal of the public status before Firewall/native network teardown.

The internal Firewall component may retain its own private status record under `/data/nanosuite/firewall/` for component diagnostics.

## Shutdown

Normal order:

1. request Firewall HTTPS updater stop and join it;
2. release the updater SceNet lease;
3. DNS worker stop and join;
4. DNS shared SceNet lease release;
5. public suite status removal;
6. selective route restoration;
7. default-route restoration;
8. IPFW restoration;
9. remaining component leases release;
10. shared SceNet pool destroy;
11. final SceNet Term;
12. log/lock cleanup.

The updater is admitted after DNS startup. When integrated DNS is enabled, nanoSUITE starts the updater only if engine status proves the DNS worker alive and the IPv4 loopback listener active; otherwise the optional GitHub update check is skipped without changing Firewall state. The updater is drained before DNS because its native resolver may depend on the console's loopback DNS configuration. If that worker does not finish within the bounded shutdown wait, nanoSUITE retains its SceNet lease and leaves DNS alive until terminal process exit instead of removing the resolver underneath live native code.

A failed DNS worker join or DNS lease release takes a terminal fail-closed path. It does not continue into normal Firewall teardown. On the route-isolation fallback this means returning before `nf_runtime_restore()` and before releasing the qualified Sony-adapter SceNet lease.

The global status publisher is shared by both runtime families. A component compromise dominates the combined state: a compromised Firewall or DNS component is always published as global `COMPROMISED`, never hidden behind a degraded state.

## Evidence boundary

A green host/PS5 build proves source contracts, parent-regression coverage, compilation and packaging. It does **not** prove console packet effects.

The integrated ELF must be qualified again on real firmware 13.60 before release.
