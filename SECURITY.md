# Security model

nanoSUITE Encore combines two complementary layers:

1. native packet/routing enforcement from nanoFIREWALL Encore;
2. DNS/hostname policy from nanoDNS Encore.

This is defense in depth, not an absolute universal protection guarantee.

## Core invariants

- One process owns the integrated runtime.
- One shared SceNet owner performs process-level Init/Term.
- One shared 64 KiB SceNet pool supports socket-based DNS operation.
- Every Firewall backend, the Firewall startup update worker and the DNS worker own explicit SceNet leases while active.
- Final pool destruction and SceNet Term are forbidden while any client lease remains.
- A stalled Firewall update worker retains its SceNet lease, so abnormal shutdown cannot terminate shared networking underneath live native resolver code.
- Firewall admission precedes DNS global verification.
- DNS success never upgrades a failed Firewall.
- DNS failure never automatically tears down an already verified Firewall during runtime.
- DNS worker teardown is completed before native Firewall restoration.
- If DNS teardown or its lease release is ambiguous, normal Firewall/SceNet teardown is aborted.
- Broad route flushes are forbidden.
- Native cleanup remains ownership-scoped.
- Global suite status is removed before network teardown so a stale VERIFIED record cannot survive a controlled shutdown.

## Parent-code preservation

The highest-risk Firewall algorithms are not rewritten. A deterministic transform is applied to the pinned validated v0.1.1 source.

The complete parent Python contract suite is executed against the transformed source. Exactly two standalone lifecycle assertions are translated from backend-local SceNet calls to equivalent shared-lease assertions.

## DNS policy safety

Mandatory policy is evaluated before configurable exceptions and overrides. A mandatory protected name cannot fall through to upstream resolution.

If the requested DNS profile cannot be loaded, the compiled mandatory masks may continue serving as a protective fallback, but the DNS component remains `DEGRADED` and retries the requested profile. Fallback operation is never sufficient for global or DNS `VERIFIED` status.

The integrated DNS profile is parsed fail-closed. Unknown/malformed sections, invalid known network values, duplicate sensitive keys, embedded NUL data, non-loopback listener addresses, invalid upstream addresses and per-upstream timeouts outside 50–2000 ms reject the requested profile. The `log=` key is compatibility metadata only; nanoSUITE never opens a second DNS log.

Upstream replies must match the request identity and are rejected if protected aliases/names appear in supported name-bearing records.

## Filesystem safety

Runtime config/status publication uses bounded files and no-follow/openat-style operations where implemented. The global suite status is published atomically.

## Qualification boundary

A successful CI build is not hardware qualification.

nanoSUITE must be retested as one integrated binary on firmware 13.60 for startup, packet effect, DNS behavior, shutdown and restart before a release.

Other firmware versions remain unqualified until independently tested.
