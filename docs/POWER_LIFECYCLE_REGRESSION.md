# Integrated power lifecycle regression

Status: OPEN. No release or autoload qualification.

The integrated runtime inherits the stop diagnostics from the pinned firewall source `571c3b7097ba3b9ae773f36ca414cb00c8e8acdf`. The current integration build is not evidence that the hardware power lifecycle works. The standalone DNS user's positive observation does not qualify the combined runtime.

See the [standalone regression and evidence criteria](https://github.com/niakw/nanoFirewall-Encore/blob/34bf70b1610e82a88df0ff231d4df23ec6200628/docs/POWER_LIFECYCLE_REGRESSION.md). Distinguish full power-off, restart and rest-mode resume, and official content-license verification. Use a standard system configuration without third-party residents as the baseline. Treat missing runtime stop markers as unknown, not as proof of forced termination. Record shared network service cleanup results when available; do not infer controller wake from successful cleanup.

No network policy changes, license manipulation or guessed SDK calls are included. Keep the existing source pin until a source change is required; the linked firewall commit is documentation only.
