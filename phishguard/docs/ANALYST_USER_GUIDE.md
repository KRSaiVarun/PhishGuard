# Analyst User Guide

Run all commands from the repository root with the project virtual environment active.

```bash
python -m phishguard.cli scan-url https://example.com
python -m phishguard.cli scan-ioc example.com --offline
python -m phishguard.cli scan-email tests/sample_phishing.eml --offline
python -m phishguard.cli scan-batch data/test_urls.txt --offline
python -m phishguard.cli train --dataset data/demo_urls.csv
bash scripts/menu.sh
```

External intelligence is disabled unless `--intel` is supplied. Explicit opt-in can submit eligible URLs to URLhaus; do not use it for private or unauthorized indicators. `--offline` skips DNS/TLS checks. A URL may still be inspected locally.

Reports are written to `reports/`. Report output masks email local parts and sensitive query parameter values. `scripts/report_manager.sh list|latest|count` provides basic report navigation.

Severity is a heuristic prioritization aid: INFORMATIONAL (0–19), LOW (20–39), MEDIUM (40–59), HIGH (60–79), CRITICAL (80–100). A score is not a probability, and LOW/INFORMATIONAL is not a safe verdict.
