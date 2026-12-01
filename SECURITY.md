# Security model

nanoSUITE Encore combines two complementary layers:

1. packet/routing enforcement from nanoFIREWALL Encore;
2. DNS/hostname policy from nanoDNS Encore.

This improves defense in depth but does **not** make an absolute "total protection" guarantee.

## Strict-mode invariants

- Firewall admission occurs before DNS admission.
- DNS failure never causes automatic firewall teardown.
- DNS success never upgrades a degraded/compromised firewall to global VERIFIED.
- Shared SceNet teardown is forbidden while either component retains an unresolved native ownership obligation.
- Broad route flushes are forbidden.
- Component rollback must be ownership-scoped and independently verified.
- A single instance lock owns the integrated runtime.
- The final release must use a single status contract and single shutdown authority.

## Firmware boundary

The parent projects have firmware-13.60 evidence. nanoSUITE itself has **no hardware qualification yet** because integrating them into one process changes lifecycle, socket and network ownership.

A future console test must validate at minimum:

- clean startup;
- firewall packet-effect proof;
- DNS protected and permitted queries;
- no duplicate port-53 listener;
- resident heartbeat;
- normal shutdown;
- cold restart;
- default-route restoration;
- no stale native selective routes;
- no filesystem repair warning.

## Other firmware

Other exploitable PS5 firmware versions may be tested once an integrated console build exists. Results must include firmware, build SHA, suite mode, logs/status and shutdown behavior. Positive reports are evidence, not automatic qualification.
