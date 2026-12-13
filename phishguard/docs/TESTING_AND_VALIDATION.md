# Testing and Validation

Run the local tests and Bash parser checks:

```bash
python -m unittest discover -s tests -v
for f in scripts/*.sh; do bash -n "$f" || exit 1; done
```

The focused tests cover URL scheme/port validation, IOC normalization, unavailable versus confirmed threat intelligence, sensitive-query suppression, private-address TLS safeguards, report redaction, and non-executing email HTML inspection.

External provider interactions are mocked in tests. No live malicious infrastructure is used. Network behavior should be validated only with authorized, benign test domains. The included sample data is synthetic and is not a model benchmark.

Not currently validated: measured production precision/recall, adversarial robustness, exhaustive MIME parsing, external provider SLAs, or OS-level sandboxing.
