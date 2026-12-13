# IOC Analysis

PhishGuard accepts URL, domain, IP-address, and email-address indicators through `scan-ioc`. `scan-batch` accepts newline-delimited indicators or CSV with an `ioc`, `url`, `domain`, `ip`, or `email` column.

Every structured IOC records its type, normalized value, evidence source, observation time, status, confidence, and severity. First-seen and last-seen values remain `null` because the current providers do not supply them.

## Investigation flow

```mermaid
flowchart TD
  A[Authorized indicator] --> B[Classify and normalize]
  B --> C[Local lexical analysis]
  C --> D{Network checks enabled?}
  D -->|Yes| E[DNS and guarded TLS metadata]
  D -->|No| F[Record checks as skipped]
  E --> G{Explicit URLhaus opt-in?}
  F --> G
  G -->|Yes| H[Query eligible URL]
  G -->|No| I[Record intelligence as not queried]
  H --> J[Explainable assessment and report]
  I --> J
```

Email-address IOC lookup is not implemented. Email identifiers are recorded but are not assigned an external reputation verdict.

## Risk scoring

The 0–100 score is a heuristic prioritization value, not a probability. URL structural indicators contribute up to 30 points, a phishing-classified local model contributes up to 35 points, and an eligible confirmed URLhaus match sets the score to 100. A successful provider request or unavailable check contributes no points. Email assessments add points once per evidence category (sender identity, social engineering, authentication, HTML structure, or malformed embedded IOC), then incorporate the mean score of analyzed embedded URLs; the total is capped at 100. These weights are initial educational defaults, not statistically calibrated thresholds.
