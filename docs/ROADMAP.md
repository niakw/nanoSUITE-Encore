# Integration roadmap

## Phase 1 — coordinator foundation

- [x] repository initialized on `main`;
- [x] exact component evidence/source pins;
- [x] fail-closed component result vocabulary;
- [x] startup/shutdown state-machine contracts;
- [x] host tests and sanitizers;
- [x] deterministic component import/transform tooling.

## Phase 2 — nanoDNS extraction

- [x] import the 1,719-rule mandatory profile;
- [x] deterministic mandatory-policy generation;
- [x] skip duplicate mandatory profile rules in dynamic RAM;
- [x] hardened DNS wire parser;
- [x] local A=0.0.0.0 and NODATA deny responses;
- [x] upstream response identity validation;
- [x] protected alias validation across Answer/Authority/Additional;
- [x] bounded upstream failover;
- [x] strict config parser and preferred `nanodns4096.ini` semantics;
- [x] reusable `dns_engine` API;
- [x] dedicated DNS worker;
- [x] remove signal/lock/SceNet lifecycle ownership from DNS engine;
- [x] real UDP host integration test;
- [x] sanitizer coverage.

## Phase 3 — nanoFIREWALL integration

Rather than rewriting the validated Firewall orchestration into a new implementation, nanoSUITE uses the pinned v0.1.1 runtime as the integration host and applies a deterministic, fail-closed transform.

- [x] pin v0.1.1 validated Firewall runtime;
- [x] preserve native selective IPv4 qualification;
- [x] preserve already-fail-closed IPv6 handling;
- [x] preserve defaultless split transport;
- [x] preserve previous-generation native route recovery;
- [x] preserve route reconciliation;
- [x] preserve carriers → deny routes → default route → IPFW restore order;
- [x] replace backend-local SceNet Init/Term with shared leases;
- [x] route route-guard/native-selective/dump/Sony-adapter through shared owner;
- [x] centralize DNS bridge + shared SceNet lease ownership in one supervisor;
- [x] use the supervisor on the packet runtime and `no_internet` route fallback;
- [x] reject incomplete `observe` integration instead of silently bypassing DNS/global status;
- [x] run the complete parent Firewall Python contract suite on transformed sources;
- [x] translate only the two standalone SceNet ownership assertions to shared-lease equivalents.

## Phase 4 — one PS5 runtime

- [x] one ELF;
- [x] process label `nanosuite`;
- [x] one singleton lock;
- [x] read-only admission guard against active/unprovable standalone nanoFIREWALL/nanoDNS residents;
- [x] periodic runtime monitoring for standalone parent lock conflicts on packet and route paths;
- [x] stale unlocked legacy lock files accepted without deletion;
- [x] AuthID is read-only diagnostics only; DNS admission is based on the real shared-lease/listener capability path and integrated code never rewrites process AuthID;
- [x] one shared SceNet Init/Term;
- [x] one shared 64 KiB SceNet socket pool;
- [x] one root configuration;
- [x] atomic Firewall config projection;
- [x] one primary log pair;
- [x] public global 80-byte status wire;
- [x] Firewall + DNS component health projection;
- [x] exact component + SDK build manifest;
- [x] pinned PS5 SDK build;
- [x] one candidate ZIP artifact;
- [x] final offline audit of generated installation tree and documentation.

## Phase 5 — console qualification

**Firmware 13.60 first.**

Required evidence:

- [ ] exact candidate/build SHA confirmed in log and manifest;
- [ ] standalone parent active-lock conflict refuses nanoSUITE with exit 22 before log/network side effects;
- [ ] stale unlocked parent lock files do not block nanoSUITE startup;
- [ ] late standalone parent launch is detected during residency and forces compromised/fail-closed retention, including the Sony lease on the route fallback;
- [ ] single resident / no duplicate Firewall or nanoDNS payload;
- [ ] AuthID observation is logged with `mutation=NONE admission=LISTENER_CAPABILITY`, and DNS qualification depends on the real listener rather than AuthID equality;
- [ ] shared SceNet init + 64 KiB pool startup succeeds;
- [ ] with the DNS worker + IPv4 listener active, the optional HTTPS updater can resolve/connect/fetch through the same shared SceNet lifecycle without pool/resource failure;
- [ ] Firewall selective packet-effect transition succeeds;
- [ ] `no_internet` packet path or route-isolation fallback reports the expected assurance and DNS supervisor state;
- [ ] 5,478-class native deny route path/readback remains correct for current database;
- [ ] DNS listener starts on IPv4 loopback;
- [ ] mandatory protected A query through the PS5/system resolver path (with console DNS set to 127.0.0.1) returns local 0.0.0.0;
- [ ] protected AAAA/other query returns NODATA;
- [ ] permitted upstream A query succeeds;
- [ ] protected upstream alias cannot bypass DNS policy;
- [ ] global `status.bin` reports correct combined state;
- [ ] IPv6 remains fail-closed when unqualified;
- [ ] normal shutdown drains/releases the Firewall updater, then DNS, before Firewall restore;
- [ ] failed `no_internet` route restoration retains the Sony SceNet lease/native recovery context and prevents final Term;
- [ ] shared pool is destroyed before final SceNet Term;
- [ ] cold restart after clean shutdown;
- [ ] stale-route recovery after intentionally interrupted prior generation;
- [ ] no duplicate listener/process;
- [ ] extended stability/reconciliation run.

Only after console qualification should a normal GitHub release be considered.
