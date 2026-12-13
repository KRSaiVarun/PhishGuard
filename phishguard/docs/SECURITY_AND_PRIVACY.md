# Security and Privacy

- Use the tool only for indicators and messages you are authorized to investigate.
- URLhaus is not queried by default. `--intel` explicitly opts eligible URLs into third-party submission.
- Sensitive-looking query keys (for example token, password, reset, or session) suppress URLhaus submission. This heuristic cannot detect every secret.
- DNS and TLS checks make network connections; use `--offline` to disable them.
- TLS probes are skipped when DNS returns any non-global address. No page content is fetched.
- Email HTML is parsed as text; remote resources and attachments are not opened or executed.
- JSON reports redact email local parts and values of sensitive URL query parameters. Preserve original evidence separately when required.
- Bash scan logs avoid echoing submitted indicators. Treat log files as operational records and protect them according to local policy.
- Never commit credentials or private indicators. `.env.example` contains configuration guidance only.
- An unavailable check is not a negative finding. A low score is not proof of safety.

PhishGuard is not a substitute for incident response policy, endpoint protection, a sandbox, or a dedicated threat-intelligence platform.
