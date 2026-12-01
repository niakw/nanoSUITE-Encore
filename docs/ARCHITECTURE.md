# nanoSUITE Encore architecture

## Objective

nanoSUITE Encore integrates nanoFIREWALL Encore and nanoDNS Encore into **one resident PS5 process**. The design intentionally avoids a launcher that merely starts two existing payloads.

The integrated runtime owns:

- one process/instance lock;
- one signal/shutdown authority;
- one SceNet lifecycle;
- one interface/route census;
- one global status record;
- one log rotation policy;
- one configuration root;
- one ordered component lifecycle.

The firewall and DNS implementations remain separately testable engines with explicit APIs.

## Layering

```text
suite_main
   |
   +-- suite_runtime / status / config / log
   |
   +-- suite_net_runtime
   |      +-- sceNetInit / pool ownership
   |      +-- topology snapshot
   |      +-- monotonic clock / stop signal
   |
   +-- firewall_engine
   |      +-- IPFW transaction
   |      +-- default-route containment
   |      +-- native selective routes
   |      +-- firewall reconciliation
   |
   +-- dns_engine
          +-- UDP :53 listeners
          +-- mandatory masks
          +-- selected INI policy
          +-- bounded upstream resolver
          +-- DNS response validation
```

## Component API

Every engine must expose bounded lifecycle operations:

```c
prepare(ctx)
start(ctx)
verify(ctx)
tick(ctx)
stop(ctx)
```

Operations return one of:

- `OK` — postcondition is proven;
- `RETRYABLE` — not active, safe to retry;
- `FAILED_CLEAN` — failed with no remaining native ownership obligation;
- `COMPROMISED` — native state may have changed and broad cleanup is forbidden.

This distinction is mandatory. A component may not return `FAILED_CLEAN` after a partial native mutation unless it has independently verified rollback.

## Startup ordering

1. suite lock and configuration;
2. shared network context;
3. topology inventory;
4. firewall prepare/start/verify;
5. DNS prepare/start/verify;
6. global VERIFIED publication;
7. resident reconcile loop.

The DNS engine is never admitted before firewall verification in strict mode.

### DNS failure

A DNS listener/config/upstream failure **does not tear down a verified firewall**. The suite enters `DEGRADED_DNS`, keeps firewall protection active and may retry DNS.

### Firewall failure

A clean pre-activation firewall failure prevents DNS startup.

A compromised firewall failure keeps the shared network context alive so the firewall adapter retains the authority required for an explicit verified restoration. nanoSUITE must not call `sceNetTerm` underneath unresolved native state.

## Shutdown ordering

The outer suite shutdown is:

```text
DNS stop/drain
  -> firewall stop
       -> firewall-owned split carriers removed
       -> firewall-owned deny routes removed
       -> captured default route restored and verified
       -> IPFW restored last
  -> shared network context close
  -> suite status remove
  -> suite lock release
```

The firewall engine retains its own internal fail-closed teardown order. nanoSUITE does not duplicate or bypass that logic.

## Shared SceNet ownership

This is the main integration change compared with two standalone payloads.

Standalone nanoDNS currently initializes/terminates SceNet itself. Standalone nanoFIREWALL owns its own native network lifecycle. nanoSUITE must extract those concerns behind adapters so that **only suite_net_runtime owns process-level SceNet init/term**.

Component engines may receive access to sockets/native APIs through the shared context, but they may not independently terminate the process-wide network service.

## Configuration

The target root is:

```text
/data/nanosuite/
  nanosuite.ini
  nanodns4096.ini
  status.bin
  nanosuite.log
  nanosuite.prev.log
  resident.lock
  firewall/
    allow-ip.db
    deny-ip.db
    allow-active.db
    deny-active.db
    ...
```

There is no plan to have the integrated runtime simultaneously mutate the standalone `/data/nanofirewall` and `/data/nanodns` trees.

## Status model

The final status wire will report component state separately, for example:

- firewall: VERIFIED / DEGRADED / COMPROMISED;
- firewall assurance: ROUTE_ISOLATION_V1 / NATIVE_SELECTIVE_V1 / PACKET_FILTER_V1;
- DNS: VERIFIED / DEGRADED / DISABLED;
- global: VERIFIED only when every required layer is verified.

A DNS-only success can never mask a compromised firewall.

## Evidence boundary

nanoSUITE is new code. Parent-project evidence is input evidence, not suite qualification. Firmware 13.60 must be retested after the shared lifecycle and single-ELF integration are complete.
