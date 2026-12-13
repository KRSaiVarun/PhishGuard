# Network Intelligence

The Python investigation engine performs hostname resolution and optional TLS certificate inspection. TLS probes use a short timeout and are restricted to DNS results classified as globally routable. Private, loopback, link-local, multicast, reserved, and other non-global results prevent the active TLS probe.

`scripts/network_check.sh` is a passive diagnostics helper. If `dig` is available, it queries A, AAAA, MX, NS, and TXT records and prints local interfaces and listening sockets. It does not scan remote ports or address ranges.

## Limitations and privacy

DNS requests are sent to the system-configured resolver. TLS checks contact the target host. Use `--offline` to skip both from Python scans. A public hostname may change its DNS answer over time; the check is a point-in-time observation and is not a guarantee of safety.

The Python engine does not perform WHOIS/RDAP, reverse DNS, broad port scans, or hosting-provider attribution.
