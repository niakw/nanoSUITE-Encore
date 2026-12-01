# Integration roadmap

## Phase 1 — coordinator foundation (current)

- [x] empty repository initialized on main;
- [x] component evidence/source pins;
- [x] shared component result vocabulary;
- [x] suite lifecycle state machine;
- [x] firewall-first startup contract;
- [x] DNS-degraded fail-closed behavior;
- [x] DNS -> firewall -> shared-network shutdown contract;
- [x] host lifecycle tests;
- [x] unified config sketch;
- [x] component source import tooling.

## Phase 2 — DNS extraction

- [x] extract mandatory DNS policy into a generated reusable module;
- [x] extract hardened DNS wire parser / local mandatory deny response builder;
- [x] extract upstream response identity / protected-alias validation;
- [ ] split remaining nanoDNS process lifecycle from DNS listener/runtime;
- [ ] create `dns_engine` API;
- [ ] remove independent SceNet init/term from the engine;
- [x] preserve mandatory 1719-mask policy parity;
- [ ] preserve preferred `nanodns4096.ini` semantics;
- [ ] host-test wire/parser/upstream behavior through the new API.

## Phase 3 — firewall adapter

- [ ] wrap v0.1.1 runtime as `firewall_engine`;
- [ ] preserve exact native selective route behavior;
- [ ] move top-level signal/status ownership to suite;
- [ ] make SceNet ownership injectable/shared;
- [ ] retain all firewall contract tests.

## Phase 4 — one PS5 ELF

- [ ] suite main / process label;
- [ ] one resident lock;
- [ ] one SceNet pool/lifecycle;
- [ ] one log pair;
- [ ] one status wire;
- [ ] one configuration root;
- [ ] PS5 SDK build;
- [ ] package exactly one ELF + config/policy files.

## Phase 5 — console qualification

Firmware 13.60 first:

- [ ] startup and resident heartbeat;
- [ ] firewall selective block test;
- [ ] DNS protected A test;
- [ ] permitted upstream A test;
- [ ] IPv6 fail-closed behavior;
- [ ] normal shutdown;
- [ ] restart after shutdown;
- [ ] stale-route recovery;
- [ ] no duplicate listener/process;
- [ ] extended stability.

Only after that should a normal GitHub release be considered.
