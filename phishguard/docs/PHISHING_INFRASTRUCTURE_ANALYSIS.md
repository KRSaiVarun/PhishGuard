# Phishing Infrastructure Analysis

The URL analyzer extracts lexical features including hostname length, subdomain depth, IP-literal use, suspicious terms, `@`, port presence, fragments, punycode, and encoded characters. These are indicators for analyst review, not proof of malicious activity.

The application does not open a page, follow redirects, execute content, enumerate hosts, or scan ports. DNS resolution uses the configured system resolver. TLS inspection is attempted only for HTTPS after resolution, and is skipped if any returned address is private, reserved, or otherwise non-global. The TLS connection is made to a resolved address while retaining hostname certificate validation.

The current implementation does not provide domain-age records, WHOIS/RDAP, hosting attribution, homograph similarity scoring, CNAME/MX/NS analysis in the Python engine, or redirect-chain inspection. `scripts/network_check.sh` can display DNS record types when `dig` is installed.

Do not infer a threat actor, provider, or ownership from an IP address alone. Unavailable DNS/TLS checks are recorded as unavailable and do not imply a clean result.
