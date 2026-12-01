# Security model

nanoSUITE Encore combines two complementary layers:

1. native packet/routing enforcement from nanoFIREWALL Encore;
2. DNS/hostname policy from nanoDNS Encore.

This is defense in depth, not an absolute universal protection guarantee.

## Core invariants

- One process owns the integrated runtime.
- Before log/config/network side effects, nanoSUITE probes the standalone nanoFIREWALL and nanoDNS record locks with `F_GETLK`; active or unprovable legacy ownership refuses startup, while an unlocked stale file is accepted.
- The legacy guard never creates, locks, unlocks, truncates or deletes the parent lock files.
- The same read-only legacy-lock probe runs periodically while resident. A late standalone conflict is treated as an ownership compromise: global status becomes compromised and normal Firewall/route restoration is withheld. On the route fallback, the Sony SceNet lease is also retained so final SceNet termination cannot run underneath retained isolation state.
- Any failed `no_internet` route restoration returns before Sony-adapter close, retaining the shared SceNet lease and recovery context instead of terminating networking under unproven route state.
- nanoSUITE never rewrites the process AuthID for DNS. It records the current AuthID only as diagnostics; matching `0x4801000000000013` is not admission authority. DNS capability is proven by the actual shared-lease + loopback-listener path.
- One shared SceNet owner performs process-level Init/Term.
- One shared 64 KiB SceNet pool supports socket-based DNS operation.
- Every Firewall backend and the Firewall startup update worker own explicit SceNet leases while active.
- One DNS supervisor owns the DNS SceNet lease and is the only layer allowed to start/tick/stop the DNS bridge.
- A refused DNS SceNet client lease or ambiguous DNS teardown/release is latched as `COMPROMISED` for the process; nanoSUITE does not self-heal that ownership ambiguity in-place.
- DNS profile/transport degradation remains retryable, but a DNS SceNet ownership compromise is not: packet/route progression stops and existing enforcement/recovery state is retained fail-closed.
- With integrated DNS enabled, startup preserves the validated parent lifecycle ABI exactly: `sceNetInit` must report raw `0`, and the one final shared `sceNetTerm` is constrained to raw `0`. Any other raw result is unqualified and rejected before Firewall runtime admission.
- Final pool destruction and SceNet Term are forbidden while any client lease remains.
- A failed shared-pool destruction, final SceNet Term, or aggregate-owner consistency check is terminal for the process and is never retried in-place.
- Fail-closed terminal exits that intentionally retain SceNet/route/status state keep `nanosuite.lock` held until `_exit`; the singleton is never released into a still-live process with ambiguous native ownership.
- A refused Firewall updater lease is treated as a shared-owner compromise, not as an optional update failure.
- An ambiguous Firewall updater lease release is latched for the process; nanoSUITE retains the lease marker and never retries that release in-place.
- A stalled Firewall update worker retains its SceNet lease, so abnormal shutdown cannot terminate shared networking underneath live native resolver code.
- Firewall admission precedes DNS global verification.
- DNS success never upgrades a failed Firewall.
- DNS failure never automatically tears down an already verified Firewall during runtime.
- DNS `VERIFIED` proves the integrated profile/worker/listener state only. It does not prove that the PS5 system resolver is configured to loopback or that software cannot bypass the system resolver with direct DNS/IP traffic.
- On the packet runtime, the Firewall HTTPS updater is joined and its lease released before DNS teardown; this avoids removing the loopback resolver underneath native resolver code.
- DNS worker teardown and DNS lease release are completed before native Firewall restoration on both packet and route-isolation runtimes.
- If DNS teardown or its lease release is ambiguous, normal Firewall/SceNet teardown is aborted.
- Broad route flushes are forbidden.
- Native cleanup remains ownership-scoped.
- Global suite status is removed before network teardown so a stale VERIFIED record cannot survive a controlled shutdown.

## Integrated mode boundary

nanoSUITE strict admits `allow_internet_except`, `block_internet_except`, `no_internet` and `rules`. The parent Firewall `observe` mode is not currently admitted because it does not yet carry the same integrated DNS/global-status lifecycle. Rejecting it is deliberate; nanoSUITE does not silently run a partial integration.

For `no_internet`, the qualified packet runtime is preferred when available. The parent route-isolation fallback remains supported and now uses the same DNS supervisor, global status contract and DNS-before-Firewall teardown ordering.

## Parent-code preservation

The highest-risk Firewall algorithms are not rewritten. A deterministic transform is applied to the pinned validated v0.1.1 source.

The complete parent Python contract suite is executed against the transformed source. Exactly two standalone lifecycle assertions are translated from backend-local SceNet calls to equivalent shared-lease assertions.

## DNS policy safety

Mandatory policy is evaluated before configurable exceptions and overrides. A mandatory protected name cannot fall through to upstream resolution.

If the requested DNS profile cannot be loaded, the compiled mandatory masks may continue serving as a protective fallback, but the DNS component remains `DEGRADED` and retries the requested profile. Fallback operation is never sufficient for global or DNS `VERIFIED` status.

The integrated DNS profile is parsed fail-closed. Unknown/malformed sections, invalid known network values, duplicate sensitive keys, embedded NUL data, non-loopback listener addresses, invalid upstream addresses and per-upstream timeouts outside 50–2000 ms reject the requested profile. The `log=` key is compatibility metadata only; nanoSUITE never opens a second DNS log.

Upstream replies must match the request identity and are rejected if protected aliases/names appear in supported name-bearing records.

## Filesystem safety

Runtime config/status publication uses bounded files and no-follow/openat-style operations where implemented. File contents are fsynced before atomic rename; directory fsync is also used when the underlying PS5 filesystem supports it, while explicit unsupported-operation errors do not block startup or shutdown. The global suite status is published atomically.

## Qualification boundary

A successful CI build is not hardware qualification.

nanoSUITE must be retested as one integrated binary on firmware 13.60 for startup, packet effect, DNS behavior, shutdown and restart before a release.

Other firmware versions remain unqualified until independently tested.
