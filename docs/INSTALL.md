# Installation and console-test guide

> nanoSUITE is currently an integrated **candidate**, not a released/qualified payload.

## Candidate layout

The CI artifact is one ZIP. Extract its `data/` tree at the PS5 filesystem root.

Expected files include:

```text
/data/pldmgr/payloads/local/nanosuite/nanosuite.elf
/data/nanosuite/nanosuite.ini
/data/nanosuite/nanodns4096.ini
/data/nanosuite/build-manifest.json
/data/nanosuite/firewall/...
```

Do not run standalone nanoFIREWALL or standalone nanoDNS at the same time as nanoSUITE. The integrated payload is intended to own both functions.

Supported strict-suite Firewall modes for this candidate are `allow_internet_except`, `block_internet_except`, `no_internet` and `rules`. Do not select `observe`: nanoSUITE rejects it until that diagnostic mode has the same integrated DNS/global-status lifecycle.

## Console DNS settings

For DNS protection, configure the console DNS to loopback as required by nanoDNS Encore:

```text
127.0.0.1
```

The integrated DNS worker binds a local-only listener. The profile may use IPv4 loopback (`127/8`) and `::1` (or disable IPv6); LAN/WAN listener addresses are rejected. Upstream resolvers remain configured in the DNS profile, with a 50–2000 ms timeout allowed per attempt.

## First qualification target

Use **PS5 firmware 13.60** first. That is where both parent projects have real hardware evidence.

Before treating nanoSUITE as qualified, verify the exact candidate SHA in:

- `/data/nanosuite/nanosuite.log`;
- `/data/nanosuite/build-manifest.json`.

## Evidence to collect

After a manual launch, collect:

```text
/data/nanosuite/nanosuite.log
/data/nanosuite/nanosuite.prev.log
/data/nanosuite/status.bin
/data/nanosuite/firewall/network-rejected.log
/data/nanosuite/firewall/network-rejected.prev.log
/data/nanosuite/build-manifest.json
```

Do not publish private network identifiers or account information.

## Initial test sequence

Use a single candidate build for the sequence.

1. Launch nanoSUITE manually.
2. Confirm one resident and no standalone nanoDNS/nanoFIREWALL resident.
3. Confirm log reports shared SceNet ready.
4. Confirm DNS reports verified with the expected mandatory count.
5. Confirm the global status is present and combined state is correct.
6. Verify a mandatory protected A name returns `0.0.0.0`.
7. Verify a permitted name resolves through upstream DNS.
8. Verify the Firewall target is blocked through the native selective packet-effect path.
9. Keep the resident active long enough to observe reconciliation.
10. Stop normally.
11. Confirm the Firewall update worker drains/releases its SceNet lease first, then DNS drains/releases its lease, all before Firewall restoration.
12. Exercise `no_internet`; if the route-isolation fallback is selected, confirm the log reports the route-fallback DNS supervisor and that DNS drains before route restoration.
13. Cold start and verify normal network state is restored before relaunch.
14. Relaunch the same candidate and verify no stale ownership failure.

## Shutdown warning

If nanoSUITE reports a compromised DNS worker, route recovery or SceNet lifecycle, do not repeatedly relaunch different payloads on top of that state. Preserve the logs and reboot/network-reset as directed by the runtime diagnostics.

## Other firmware

Other exploitable PS5 firmware tests are welcome **after** the 13.60 integrated baseline is established. Report the exact firmware, candidate SHA, configuration, logs/status and shutdown outcome.
