# Component boundaries and extraction plan

## nanoFIREWALL Encore

Validated v0.1.1 release evidence remains pinned to:

`f46893df0efabc1d93ce98b373a76e7d85f320cd`

nanoSUITE integration source is pinned to:

`a6da4a5b90b8733bad747afda3ab817f6415b5f0`

That integration delta only makes parser bounds explicit for static analysis; it does not inherit additional hardware qualification and is requalified as part of nanoSUITE.

The suite adapter must preserve the tested enforcement logic, especially:

- native selective IPv4 qualification;
- already-fail-closed IPv6 family handling;
- defaultless selective baseline;
- two owned IPv4 /1 carriers;
- strict native route ownership;
- previous-generation recovery;
- route reconciliation;
- carriers -> deny routes -> default restore -> IPFW restore shutdown order;
- explicit status assurance semantics.

### Firewall integration boundary

The validated Firewall orchestration remains in the pinned `runtime_main.c`; nanoSUITE applies a deterministic transform rather than rewriting the enforcement algorithms. Process-level paths, config/status roots and SceNet ownership are adapted while the parent enforcement/recovery machinery remains intact.

The `no_internet` route-isolation fallback is retained and now participates in the same suite DNS/global-status lifecycle. The parent `observe` mode remains available standalone but is intentionally not admitted by nanoSUITE strict yet.

## nanoDNS Encore

Validated release evidence is pinned to:

`41e0867ff935b9effff071a86b98d5708850db29`

Integration work tracks current source:

`697e8f7c362954353ea2275dd1bde907c54d19c7`

The integration source contains post-release lifecycle changes and therefore has to be qualified again as part of nanoSUITE.

nanoDNS currently concentrates configuration, process lifecycle, SceNet ownership, listener management, DNS parsing and policy in one `main.c`. The first major refactor is to separate process concerns from DNS-engine concerns.

### DNS integration boundary

The reusable DNS engine/bridge is now wrapped by a suite-level supervisor that owns the DNS SceNet lease and the start/retry/stop lifecycle. No packet or route runtime may acquire/release that DNS lease directly.

The reusable DNS engine keeps:

- mandatory mask matching;
- INI parsing and bounded policy storage;
- UDP listener/query handling;
- fail-closed protected-name replies;
- upstream timeout/failover;
- reply identity/alias validation.

The suite layer takes over:

- signals;
- process label;
- resident lock;
- top-level log lifecycle;
- SceNet init/term;
- final exit code;
- global status publication.

## No hidden two-process fallback

A build is not considered nanoSUITE if it simply contains both standalone ELFs and starts them sequentially. During development, standalone binaries may be used for comparison tests, but the release target is one integrated resident ELF.
