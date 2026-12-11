"""
NetShield - Basic TCP Port Scanner
Use only against localhost or systems you own / are authorized to test.
"""
import argparse
import socket
from datetime import datetime

COMMON_PORTS = {
    21: ("FTP", "Avoid plaintext FTP; prefer SFTP/FTPS."),
    22: ("SSH", "Restrict access and use key-based authentication."),
    23: ("Telnet", "Disable Telnet; it sends traffic in plaintext."),
    25: ("SMTP", "Ensure relay restrictions and secure mail configuration."),
    53: ("DNS", "Review exposure and restrict recursion where appropriate."),
    80: ("HTTP", "Use HTTPS and review application security."),
    110: ("POP3", "Prefer encrypted mail protocols."),
    139: ("NetBIOS", "Restrict exposure, especially on public networks."),
    443: ("HTTPS", "Review TLS configuration and certificate validity."),
    445: ("SMB", "Restrict access and keep SMB patched."),
    3306: ("MySQL", "Do not expose database ports publicly; restrict by firewall."),
    3389: ("RDP", "Restrict access, require MFA/VPN, and keep patched."),
    5432: ("PostgreSQL", "Restrict access to trusted hosts."),
    8080: ("HTTP-alt", "Review whether the service should be externally reachable."),
}

def scan_port(host, port, timeout):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((host, port)) == 0
    except (socket.gaierror, OSError):
        return False
    finally:
        sock.close()

def main():
    parser = argparse.ArgumentParser(description="NetShield basic TCP port scanner")
    parser.add_argument("host", help="Authorized target hostname or IP (e.g. 127.0.0.1)")
    parser.add_argument("--start", type=int, default=1, help="Starting TCP port (default 1)")
    parser.add_argument("--end", type=int, default=1024, help="Ending TCP port (default 1024)")
    parser.add_argument("--timeout", type=float, default=0.25, help="Socket timeout seconds")
    parser.add_argument("--output", default="scan_report.txt", help="Report output path")
    args = parser.parse_args()

    if not (1 <= args.start <= args.end <= 65535):
        parser.error("Ports must satisfy 1 <= start <= end <= 65535")

    try:
        resolved = socket.gethostbyname(args.host)
    except socket.gaierror:
        parser.error("Could not resolve target hostname")

    print(f"NetShield scan: {args.host} ({resolved}) | TCP {args.start}-{args.end}")
    print("Scan only systems you own or are authorized to assess.")
    opened = []
    for port in range(args.start, args.end + 1):
        if scan_port(resolved, port, args.timeout):
            service, advice = COMMON_PORTS.get(port, ("Unknown / custom service", "Confirm service identity and whether exposure is required."))
            opened.append((port, service, advice))
            print(f"[OPEN] {port:5}  {service}")

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        "NETSHIELD - TCP PORT SCAN REPORT",
        f"Timestamp: {timestamp}",
        f"Target: {args.host} ({resolved})",
        f"Ports scanned: {args.start}-{args.end}",
        f"Open TCP ports found: {len(opened)}",
        "",
        "Findings (open port does not automatically mean a vulnerability):"
    ]
    if not opened:
        lines.append("No open TCP ports detected in the selected range.")
    for port, service, advice in opened:
        lines += [f"- Port {port}: {service}", f"  Recommendation: {advice}"]
    lines += ["", "Limitations: TCP reachability only; no exploit testing, CVE confirmation, or authenticated assessment."]
    report = "\n".join(lines)
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"\nScan complete. Report saved to: {args.output}")

if __name__ == "__main__":
    main()
