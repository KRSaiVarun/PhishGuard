# Threat Intelligence

## Current implementation

PhishGuard currently integrates with URLhaus as an optional URL lookup provider. The CLI does not submit indicators to external providers by default. `--intel` is an explicit opt-in; `--no-intel` remains available for scripts and repeatable offline workflows.

The provider result records its source, query time, provider status, URL status, tags, and whether a matching record was returned. Provider errors, malformed responses, and skipped queries are kept distinct from a clean lookup. Only a returned URL match contributes confirmed-threat evidence to the risk assessment.

Sensitive query parameters whose names suggest credentials or reset/session tokens cause URLhaus submission to be skipped, even when `--intel` is supplied. This is a conservative safeguard, not a complete secret detector. Review and sanitize indicators before any external submission.

## Limitations

- URLhaus is the only implemented provider. VirusTotal, PhishTank, OpenPhish, AbuseIPDB, and OTX are not implemented.
- No local result cache, provider rate-limit scheduler, or API-key management is implemented.
- A provider's no-match response is not proof of legitimacy.
- Network errors and provider results depend on the remote service and time of query.

## Extension contract

Future providers should return a validated result with `source`, `queried_at`, `available`, `confirmed_match`, and provider-specific evidence. Provider availability must never increase risk by itself. Secrets should be read from environment variables, never committed.
