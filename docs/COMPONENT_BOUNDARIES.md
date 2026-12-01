# Component boundaries and extraction plan

## nanoFIREWALL Encore

Initial runtime source is pinned to the v0.1.1 release commit:

`f46893df0efabc1d93ce98b373a76e7d85f320cd`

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

### Firewall adapter target

```c
firewall_engine_prepare(...)
firewall_engine_start(...)
firewall_engine_verify(...)
firewall_engine_tick(...)
firewall_engine_stop(...)
firewall_engine_status(...)
```

The first extraction should move orchestration out of standalone `runtime_main.c` without rewriting the native enforcement algorithms.

## nanoDNS Encore

Validated release evidence is pinned to:

`41e0867ff935b9effff071a86b98d5708850db29`

Integration work tracks current source:

`697e8f7c362954353ea2275dd1bde907c54d19c7`

The integration source contains post-release lifecycle changes and therefore has to be qualified again as part of nanoSUITE.

nanoDNS currently concentrates configuration, process lifecycle, SceNet ownership, listener management, DNS parsing and policy in one `main.c`. The first major refactor is to separate process concerns from DNS-engine concerns.

### DNS adapter target

```c
dns_engine_prepare(...)
dns_engine_start(...)
dns_engine_verify(...)
dns_engine_tick(...)
dns_engine_stop(...)
dns_engine_status(...)
```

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
