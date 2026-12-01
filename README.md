<div align="center">

# nanoSUITE Encore
### All-in-one PS5 network protection · nanoFIREWALL Encore + nanoDNS Encore

**One resident. One lifecycle. Two protection layers.**

> Early integration development. No public release yet.

</div>

---

## What nanoSUITE Encore is

**nanoSUITE Encore** is the all-in-one integration project for:

- **[nanoFIREWALL-Encore](https://github.com/niakw/nanoFIREWALL-Encore)** — packet/routing enforcement;
- **[nanoDNS-Encore](https://github.com/niakw/nanoDNS-Encore)** — DNS/hostname policy.

The goal is not to bundle two unrelated ELF files. nanoSUITE is being designed as **one PS5 resident payload** with one startup sequence, one network lifecycle, one status contract, one configuration root and one coordinated shutdown path.

That lets both layers cooperate instead of independently initializing networking, logging, locks and shutdown state.

## Why integrate them?

The standalone projects intentionally remain independent, but an integrated runtime can do better when both are wanted:

| Separate payloads | nanoSUITE target |
|---|---|
| Two resident processes | **One resident process** |
| Separate SceNet lifecycle | **One shared network lifecycle** |
| Separate health/status files | **One global health contract** |
| Firewall starts independently from DNS | **Firewall protection established before DNS service admission** |
| Two shutdown paths | **DNS drain → firewall restore → shared network close** |
| Duplicate topology/config work | **Shared discovery and bounded caches** |
| Cross-layer state inferred indirectly | **Explicit firewall + DNS component states** |

## Architecture target

```text
                         nanoSUITE Encore
                              │
                    ┌─────────┴─────────┐
                    │  Suite coordinator │
                    │ lifecycle / status │
                    └─────────┬─────────┘
                              │
                    shared SceNet context
                              │
             ┌────────────────┴────────────────┐
             │                                 │
   nanoFIREWALL engine                 nanoDNS engine
   IPFW + native routes                local UDP DNS :53
   /0 containment                      mandatory masks
   split transport                     upstream resolver
   packet-effect proof                 reply validation
             │                                 │
             └────────────────┬────────────────┘
                              │
                        PS5 network stack
                              │
                        LAN / Internet
```

### Startup contract

1. acquire the suite instance lock;
2. initialize the shared network/runtime context once;
3. discover interfaces/routes;
4. start and verify the firewall layer;
5. only then start the DNS listener;
6. publish global suite status only after each enabled layer reports its own state;
7. remain resident and reconcile both layers.

### Shutdown contract

1. stop accepting new DNS work and drain DNS sockets;
2. close DNS listeners/upstream sockets;
3. restore nanoFIREWALL-owned routing state using its verified fail-closed teardown;
4. restore managed IPFW state last inside the firewall engine;
5. release the shared network context once;
6. remove the suite status record and release the suite lock.

**A DNS startup failure must never remove an already-active firewall just to make the suite appear healthy.** The suite remains resident in a degraded/fail-closed state and can retry DNS or wait for an explicit controlled stop.

## Component pins

Initial integration work starts from known project states:

- nanoFIREWALL Encore **v0.1.1**, validated release runtime commit `f46893df0efabc1d93ce98b373a76e7d85f320cd`;
- nanoDNS Encore **v0.4-13.60.4**, validated release commit `41e0867ff935b9effff071a86b98d5708850db29`, with later source evolution tracked separately.

Exact source/evidence pins are stored in [`COMPONENTS.lock`](COMPONENTS.lock).

## Firmware status

The parent projects have real-console evidence on **PS5 firmware 13.60**. nanoSUITE itself is a new integrated runtime and therefore starts with **no inherited hardware qualification**: it must earn its own console evidence after the component adapters and shared lifecycle are complete.

Tests on other exploitable PS5 firmware versions will be welcome once a console-test build exists.

## Current development phase

Phase 1 establishes:

- the suite coordinator and lifecycle state machine;
- strict component ordering;
- fail-closed degraded behavior;
- component source/evidence pinning;
- host tests for startup, failure and shutdown ordering;
- architecture/security documentation.

Next comes extraction of the standalone DNS runtime into a reusable `dns_engine` API and adaptation of nanoFIREWALL's runtime into a `firewall_engine` API using the suite-owned lifecycle.

## License

nanoSUITE Encore combines and modifies GPL-3.0 components. The project is distributed under **GPL-3.0** and keeps source provenance explicit.

Independent community project. No affiliation with Sony Interactive Entertainment or PlayStation.
