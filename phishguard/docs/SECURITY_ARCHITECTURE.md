# Security Architecture

```mermaid
flowchart LR
  A[CLI / Bash SOC menu] --> B[IOC normalization]
  B --> C[Local URL features and ML]
  B --> D[Email MIME parser]
  C --> E[Guarded DNS / TLS]
  D --> C
  C --> F{Explicit external-intel opt-in}
  F -->|Eligible URL only| G[URLhaus]
  F -->|No| H[Not queried]
  E --> I[Explainable risk correlation]
  G --> I
  H --> I
  I --> J[Redacted JSON report]
```

Python modules separate URL features, IOC normalization, URL/email analysis, model training, and report persistence. Bash scripts provide setup, menu, diagnostics, batch invocation, report browsing, and cache cleanup; the Python engine remains the analysis source of truth.

The tool is an educational defensive CLI, not a SIEM, certified SOC platform, sandbox, or authoritative reputation service.
