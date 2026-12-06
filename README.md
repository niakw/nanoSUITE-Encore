<div align="center">

# nanoSUITE Encore
### All-in-one PS5 network protection · nanoFIREWALL Encore + nanoDNS Encore

**One resident. One shared network lifecycle. Two independent protection layers.**

> Integrated console candidate in development. No public release yet.

</div>

---

## What nanoSUITE Encore is

**nanoSUITE Encore** combines the validated building blocks of:

- **[nanoFIREWALL-Encore](https://github.com/niakw/nanoFIREWALL-Encore)** — native PS5 packet/routing enforcement;
- **[nanoDNS-Encore](https://github.com/niakw/nanoDNS-Encore)** — local DNS/hostname policy.

The target is not a launcher containing two payloads. The current CI already produces **one PS5 ELF** containing the Firewall runtime and the extracted DNS engine.

The integration deliberately keeps the two security layers logically separate: DNS cannot claim that Firewall is healthy, and a DNS failure cannot tear down an already verified Firewall.

The PS5 runtime accepts only the canonical shipped DNS profile `/data/nanosuite/nanodns4096.ini`; configuration cannot select an arbitrary filesystem path. If that profile is missing or rejected, nanoSUITE keeps the compiled mandatory masks active as a protective fallback, reports DNS as **DEGRADED**, and retries the canonical profile. A fallback configuration is never advertised as DNS `VERIFIED`. The integrated resolver accepts loopback listeners only (`127/8`, `::1` or IPv6 disabled), validates known profile keys strictly and bounds each upstream attempt to 50–2000 ms.

## Current implementation state

The repository currently has:

- one integrated PS5 ELF build;
- one process label: `nanosuite`;
- one singleton runtime;
- a read-only legacy-resident guard that refuses active standalone nanoFIREWALL/nanoDNS locks before log/config/network side effects and keeps monitoring them while resident;
- one shared `sceNetInit` / `sceNetTerm` lifecycle;
- one shared **64 KiB SceNet socket pool**, matching nanoDNS 13.60 requirements; nanoSUITE deliberately keeps the validated size and qualifies combined DNS + HTTPS use on-console instead of guessing a larger pool;
- explicit SceNet client leases for Firewall backends, the startup update worker and the DNS supervisor;
- the optional Firewall HTTPS updater is started only after an enabled integrated DNS layer has proven a live worker + IPv4 loopback listener; otherwise that update check is skipped while Firewall operation remains unchanged;
- read-only AuthID diagnostics: nanoSUITE never rewrites the process AuthID, and DNS admission is proven by the real loopback listener rather than a loader-specific AuthID;
- one DNS supervisor that owns bridge start/retry/stop plus the DNS SceNet lease;
- the same DNS supervisor on the packet path and the `no_internet` route-isolation fallback;
- a dedicated DNS worker so upstream DNS latency cannot stall Firewall reconciliation;
- one global `nanosuite.ini`;
- a generated Firewall config projection under the suite runtime tree;
- the full **1,719-rule** nanoDNS mandatory policy with deterministic generation;
- DNS parser, local deny replies, upstream validation and failover extracted from the nanoDNS codebase;
- one public global suite status contract at `/data/nanosuite/status.bin`;
- one main log pair at `/data/nanosuite/nanosuite.log` and `nanosuite.prev.log`;
- a single installation ZIP produced by CI.

### WAN routing compatibility

`[firewall] block_wan=true` is the backward-compatible default in `nanosuite.ini`. For `allow_internet_except`, `false` preserves native WAN routing instead of using the existing selective route-rewrite fallback. `no_internet` always retains its existing isolation path even when `block_wan=false`. Other modes are unchanged.

WAN rewriting may interfere with legitimate online license verification. Preserving routes may improve compatibility but does not guarantee connectivity or verified protection. On unqualified packet paths the suite must report degraded firewall assurance; DNS availability is not proof of WAN isolation. **Full console restart required after any change.** No new hardware qualification is implied.

nanoSUITE strict currently admits the enforcement modes `allow_internet_except`, `block_internet_except`, `no_internet` and `rules`. The standalone Firewall `observe` mode is intentionally rejected by nanoSUITE until it has the same integrated DNS/global-status lifecycle.

The transformed Firewall source is also run through the parent nanoFIREWALL Python contract suite. Only the two standalone assertions that literally require backend-local SceNet Init/Term are translated to the equivalent shared-lease assertions; every other parent assertion runs unchanged.

## Why integration is more efficient

| Separate residents | nanoSUITE |
|---|---|
| Two processes | **One process** |
| Multiple network lifecycles | **One SceNet Init/Term with explicit client leases** |
| nanoDNS owns a separate SceNet pool | **One shared socket pool** |
| Independent lifecycle state | **Explicit component state + global status** |
| Firewall and DNS shutdown independently | **Updater join/release → DNS drain/release → Firewall restore → pool destroy → SceNet Term** |
| 1,719 mandatory masks may also be loaded dynamically | **Compiled mandatory policy; duplicate profile entries are skipped in RAM** |
| DNS timeout can occupy its resident loop | **Dedicated DNS worker; Firewall reconciliation remains independent** |

## Runtime architecture

```text
                       nanoSUITE Encore
                              │
               one process / one singleton lock
                              │
                   shared SceNet owner
                Init + 64 KiB socket pool
                              │
          ┌───────────────────┴───────────────────┐
          │                                       │
 nanoFIREWALL runtime                    DNS supervisor
 IPFW + native routes                 lease + bridge lifecycle
 route containment                            │
 split transport                         DNS worker
 recovery/reconciliation            UDP :53 + upstreams
          │                        1,719 mandatory masks
          │                        reply/alias validation
          │                           bounded failover
          │                                       │
          └───────────────────┬───────────────────┘
                              │
                       PS5 network stack
```

### Strict startup

1. install signal handling;
2. acquire the nanoSUITE singleton;
3. probe the standalone nanoFIREWALL and nanoDNS kernel record locks without creating or changing them;
4. refuse startup if a legacy resident is active or its lock state cannot be proven safe;
5. open the main log;
6. load and validate `nanosuite.ini`;
7. atomically project the Firewall configuration;
8. clear any stale global `status.bin` and prove that namespace clear before opening shared SceNet;
9. inspect the loader-provided AuthID for diagnostics only, without mutating process credentials;
10. initialize the single shared SceNet owner and socket pool;
11. admit and verify Firewall;
12. start the DNS supervisor, which acquires the DNS SceNet lease;
13. start and verify the DNS worker;
14. publish the global suite status;
15. enter Firewall reconciliation + DNS worker operation.

A stale **unlocked** legacy lock file is accepted; nanoSUITE checks the kernel record-lock state rather than treating file existence as a running process. The same read-only probe runs periodically while nanoSUITE is resident. If a standalone parent becomes active later, the suite publishes a compromised state and retains the current protective Firewall/route state instead of performing a concurrent normal restore.

DNS is never allowed to upgrade a failed Firewall to global `VERIFIED`. The observed AuthID is informational only: a different or unreadable value does not block DNS. Actual DNS capability is proven by acquiring the shared lease and successfully bringing up the IPv4 loopback listener; credentials are never rewritten. DNS `VERIFIED` is an internal component-readiness claim only; it does **not** prove that the PS5 system resolver is configured to `127.0.0.1` or that every application uses that resolver. Console qualification therefore includes a protected lookup through the console/system resolver path after loopback DNS is configured.

### Fail-closed shutdown

Normal shutdown is ordered:

```text
Firewall HTTPS updater stop/join
  -> updater SceNet lease release
  -> DNS worker stop/drain
  -> DNS SceNet lease release
  -> public suite status removal
  -> native selective carriers/routes restore
  -> default-route restoration
  -> IPFW restoration
  -> remaining SceNet client leases release
  -> shared socket pool destroy
  -> one final sceNetTerm
```

If the Firewall HTTPS updater is still blocked in native resolver/network code, its lease is retained and DNS is deliberately left alive until the terminal process exit; nanoSUITE never terminates shared SceNet underneath that thread. After a clean updater join, if DNS worker teardown or its SceNet lease release is not proven, nanoSUITE **does not proceed with normal Firewall restoration or SceNet termination**. This applies to both the packet runtime and the `no_internet` route-isolation fallback. On `no_internet`, a failed route restore also returns before closing the Sony adapter, preserving its SceNet lease and native recovery context. The fail-closed network state and any unresolved SceNet ownership are intentionally retained for process-exit/recovery instead of being silently reopened.

## Filesystem layout

```text
/data/pldmgr/payloads/local/nanosuite/
  nanosuite.elf

/data/nanosuite/
  nanosuite.ini
  nanodns4096.ini
  nanosuite.lock                 # runtime
  nanosuite.log                  # runtime
  nanosuite.prev.log             # runtime
  status.bin                     # public runtime status
  build-manifest.json
  firewall/
    nanofirewall.ini             # generated from nanosuite.ini at startup
    denylist.ini / allowlist.ini
    deny-ip.db / allow-ip.db
    *-active.db                  # runtime caches
    status.bin                   # internal Firewall component status
    network-rejected*.log        # Firewall diagnostic journal
```

The global status is the public nanoSUITE health authority. The Firewall component status remains an internal diagnostic.

## Component provenance

The integration is deterministic and pinned in [`COMPONENTS.lock`](COMPONENTS.lock).

- nanoFIREWALL validated release: `f46893df0efabc1d93ce98b373a76e7d85f320cd`
- nanoFIREWALL integration source: `06a1338751c50b700081a6b3ccf41b1a81105158` (resident shutdown and optional native WAN preservation; hardware wake validation pending)
- nanoDNS validated release: `41e0867ff935b9effff071a86b98d5708850db29`
- nanoDNS integration source: `697e8f7c362954353ea2275dd1bde907c54d19c7`
- PS5 Payload SDK: `4122b714c7e7a9449d403812b9d640bf7a55af3f`
- BearSSL TLS source: `7bea48e5e850ab4cafbe68d3765cdaba13a86d6f`

Every candidate package contains a build manifest recording these pins plus the exact nanoSUITE source SHA and a semantic SHA-256 of the complete canonical `COMPONENTS.lock`. The transform also verifies that the pinned nanoFIREWALL BearSSL build script names that exact BearSSL commit before the manifest is generated.

## Firmware qualification

The parent projects have real-console evidence on **PS5 firmware 13.60**. That evidence is valuable input, but **nanoSUITE is a new integrated binary and does not inherit hardware qualification automatically**.

The first nanoSUITE console qualification will therefore be performed again on firmware 13.60 and must cover both layers and their combined shutdown/restart behavior.

Once a console-test build is qualified on 13.60, tests on other exploitable PS5 firmware versions will be welcome.

## Safety boundary

nanoSUITE provides layered DNS + packet/routing protection. It does **not** claim mathematically absolute or universal “total protection”, and it does not claim support for firmware that has not been tested.

See [SECURITY.md](SECURITY.md), [architecture](docs/ARCHITECTURE.md), [status contract](docs/STATUS_CONTRACT.md), [installation/testing](docs/INSTALL.md) and the [roadmap](docs/ROADMAP.md).

## License

GPL-3.0. Source provenance from both parent projects is retained explicitly.

Independent community project. No affiliation with Sony Interactive Entertainment or PlayStation.
