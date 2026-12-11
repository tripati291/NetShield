# NetShield — Basic TCP Port Scanner

NetShield is a small Python security utility that checks TCP port reachability on a host you own or are explicitly authorized to assess. It labels common ports, provides cautious hardening recommendations, and writes a plain-text report.

## Features
- TCP connect scan for a configurable port range
- Common-port service labels and defensive recommendations
- Report generation with timestamp, target, findings, and limitations
- CLI arguments for target, port range, timeout, and output file
- No exploit payloads; open ports are not treated as proof of vulnerabilities

## Requirements
Python 3.8+ (standard library only).

## Run
```bash
python scanner.py 127.0.0.1
python scanner.py 127.0.0.1 --start 1 --end 100 --output local_report.txt
```

Only scan localhost, systems you own, or targets for which you have explicit permission.

## How it works
1. Resolve the hostname to an IPv4 address.
2. Attempt a TCP connection to each port in the chosen range with a timeout.
3. Record ports accepting connections.
4. Map common ports to service labels and general defensive advice.
5. Write a report.

## Limitations
This is an introductory TCP reachability scanner, not a full vulnerability scanner. It does not fingerprint exact versions, validate CVEs, test exploits, or perform authenticated checks. Firewall behavior and timeouts can produce false negatives.

## Resume-ready description (use only after testing)
**NetShield — TCP Port Scanner | Python, Socket Programming**
- Built a command-line TCP port scanner using Python sockets to identify reachable ports across configurable ranges.
- Added common-service mapping and defensive recommendations, with timestamped text-report generation.
- Incorporated input validation, connection timeouts, and explicit scope/limitations for safer, reliable scanning.

## Suggested next improvements
- Unit tests for argument validation and port mapping
- JSON/CSV report export
- Optional Nmap integration for service/version detection
- Risk scoring based on exposure context (not port number alone)
