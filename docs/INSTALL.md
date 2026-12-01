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

nanoSUITE now checks the parent kernel record locks before opening its log or touching network state. An actually locked standalone resident — or a legacy lock whose state cannot be safely proven — refuses startup with exit code `22`. A stale **unlocked** lock file is accepted and does not need to be manually deleted.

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
2. With no standalone parent resident active, confirm nanoSUITE starts normally even if an old unlocked legacy lock file remains.
3. Start either standalone parent deliberately, then confirm nanoSUITE refuses with exit `22` before creating/rotating its log or changing network state; stop the standalone before continuing.
4. Confirm one nanoSUITE resident and no standalone nanoDNS/nanoFIREWALL resident.
5. Confirm the log reports `mutation=NONE admission=LISTENER_CAPABILITY`; the AuthID observation may be `REFERENCE_MATCH`, `DIFFERENT` or `UNPROVEN` and is diagnostic only.
6. Confirm log reports shared SceNet ready.
7. Confirm DNS reports verified with the expected mandatory count and an active IPv4 loopback listener; this proves the integrated component is ready, not that the console is using it.
8. With the console DNS still configured to `127.0.0.1`, perform the protected-domain check through the console/system resolver path (not only a direct UDP query to the listener) and confirm the protected A result is locally blocked as expected.
8. Confirm the global status is present and combined state is correct.
9. Verify a mandatory protected A name returns `0.0.0.0`.
10. Verify a permitted name resolves through upstream DNS.
11. Verify the Firewall target is blocked through the native selective packet-effect path.
12. Keep the resident active long enough to observe reconciliation.
13. Stop normally.
14. Confirm the Firewall update worker drains/releases its SceNet lease first, then DNS drains/releases its lease, all before Firewall restoration.
15. Exercise `no_internet`; if the route-isolation fallback is selected, confirm the log reports the route-fallback DNS supervisor and that DNS drains before route restoration. If you induce/observe a route-restore failure, confirm the Sony SceNet lease/native recovery context are retained and reboot/network-reset before continuing.
16. Cold start and verify normal network state is restored before relaunch.
17. Relaunch the same candidate and verify no stale ownership failure.
18. While nanoSUITE is resident, deliberately start a standalone parent and confirm nanoSUITE reports a runtime legacy conflict / compromised state and retains protection instead of performing a normal Firewall/route restore. On the `no_internet` route fallback, confirm the log says the Sony SceNet lease is retained too; reboot/network-reset afterwards before further tests.

## Shutdown warning

If nanoSUITE reports a compromised DNS worker, route recovery or SceNet lifecycle, do not repeatedly relaunch different payloads on top of that state. Preserve the logs and reboot/network-reset as directed by the runtime diagnostics.

## Other firmware

Other exploitable PS5 firmware tests are welcome **after** the 13.60 integrated baseline is established. Report the exact firmware, candidate SHA, configuration, logs/status and shutdown outcome.
