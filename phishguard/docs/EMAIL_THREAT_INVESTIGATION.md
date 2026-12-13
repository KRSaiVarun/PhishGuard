# Email Threat Investigation

`scan-email` accepts an authorized `.eml` file and parses message headers and MIME parts without rendering active HTML or executing attachments. It inspects From, Reply-To, Return-Path, subject, plain-text content, available Authentication-Results values, and embedded HTTP(S) links. It reports basic HTML forms, remote images, hidden elements, and attachment metadata.

Embedded links are analyzed with the local URL workflow. URLhaus is opt-in and sensitive query parameters are blocked from submission. The scanner analyzes at most 20 unique embedded links and reports when the input exceeds that limit.

## Important limitations

- Authentication-Results is untrusted message content; PhishGuard does not independently verify SPF, DKIM, or DMARC.
- Sender display-name impersonation detection is heuristic.
- HTML is parsed as text only; CSS, scripts, and remote resources are never executed or loaded.
- Attachments are listed as metadata only; they are not extracted, opened, or scanned.
- Reports redact email local parts and sensitive URL query values. Keep original mail in an authorized evidence store if exact forensic preservation is required.
