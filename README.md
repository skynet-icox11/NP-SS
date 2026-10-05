# NP-SS
#!/usr/bin/env python3
# ================================================
# R3coon Phant0m — Network Port & Service Scanner
# Author: Arslan Nasir | github.com/skynet-icox11
# ================================================

import socket
import argparse
import json
import sys
import threading
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# ── Common ports & services ──────────────────────
COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 111: "RPCBind",
    135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 512: "Rexec",
    513: "Rlogin", 514: "Rsh", 587: "SMTP-TLS",
    993: "IMAPS", 995: "POP3S", 1080: "SOCKS",
    1433: "MSSQL", 1521: "Oracle", 2049: "NFS",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 9200: "Elasticsearch",
    27017: "MongoDB"
}

results = []
lock = threading.Lock()

# ── Banner ────────────────────────────────────────
def banner():
    print("""
\033[91m
 ██████╗ ██████╗  ██████╗ ██████╗ ███╗   ██╗
 ██╔══██╗╚════██╗██╔════╝██╔═══██╗████╗  ██║
 ██████╔╝ █████╔╝██║     ██║   ██║██╔██╗ ██║
 ██╔══██╗ ╚═══██╗██║     ██║   ██║██║╚██╗██║
 ██║  ██║██████╔╝╚██████╗╚██████╔╝██║ ╚████║
 ╚═╝  ╚═╝╚═════╝  ╚═════╝ ╚═════╝╚═╝  ╚═══╝
\033[0m
\033[93m  R3coon Phant0m — Port & Service Scanner
  Author : Arslan Nasir
  GitHub : github.com/skynet-icox11\033[0m
""")

# ── Resolve hostname ──────────────────────────────
def resolve_target(target):
    try:
        ip = socket.gethostbyname(target)
        return ip
    except socket.gaierror:
        print(f"\033[91m[!] Could not resolve {target}\033[0m")
        sys.exit(1)

# ── Grab banner from open port ────────────────────
def grab_banner(ip, port):
    try:
        s = socket.socket()
        s.settimeout(2)
        s.connect((ip, port))
        s.send(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = s.recv(1024).decode(errors="ignore").strip()
        s.close()
        return banner[:100] if banner else None
    except Exception:
        return None

# ── Scan a single port ────────────────────────────
def scan_port(ip, port, grab):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        result = s.connect_ex((ip, port))
        s.close()

        if result == 0:
            service = COMMON_SERVICES.get(port, "Unknown")
            try:
                service = socket.getservbyport(port)
            except Exception:
                pass

            banner_txt = grab_banner(ip, port) if grab else None

            with lock:
                results.append({
                    "port": port,
                    "state": "OPEN",
                    "service": service,
                    "banner": banner_txt
                })

            # Print live result
            b = f" | {banner_txt[:60]}" if banner_txt else ""
            print(f"  \033[92m[OPEN]\033[0m  "
                  f"Port {port:<6} | {service:<15}{b}")
    except Exception:
        pass

# ── Parse port range ──────────────────────────────
def parse_ports(port_str):
    ports = []
    for part in port_str.split(","):
        if "-" in part:
            start, end = part.split("-")
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return ports

# ── OS fingerprint (basic TTL) ────────────────────
def os_hint(ip):
    try:
        import subprocess
        out = subprocess.run(
            ["ping", "-c", "1", "-W", "1", ip],
            capture_output=True, text=True
        )
        if "ttl=64" in out.stdout.lower():
            return "Linux / Unix"
        elif "ttl=128" in out.stdout.lower():
            return "Windows"
        elif "ttl=255" in out.stdout.lower():
            return "Network Device / Router"
        return "Unknown"
    except Exception:
        return "Unknown"

# ── Save report ───────────────────────────────────
def save_report(data, output, fmt):
    if fmt == "json":
        with open(output, "w") as f:
            json.dump(data, f, indent=4)
    else:
        with open(output, "w") as f:
            f.write("=" * 50 + "\n")
            f.write("R3coon Phant0m — Scan Report\n")
            f.write("=" * 50 + "\n")
            f.write(f"Target : {data['target']}\n")
            f.write(f"IP     : {data['ip']}\n")
            f.write(f"Time   : {data['scan_time']}\n")
            f.write(f"OS Hint: {data['os_hint']}\n\n")
            f.write(f"{'PORT':<8}{'STATE':<8}"
                    f"{'SERVICE':<15}BANNER\n")
            f.write("-" * 50 + "\n")
            for r in data["open_ports"]:
                b = r["banner"] or ""
                f.write(
                    f"{r['port']:<8}{r['state']:<8}"
                    f"{r['service']:<15}{b}\n"
                )
    print(f"\n\033[93m[*] Report saved → {output}\033[0m")

# ── Main ──────────────────────────────────────────
def main():
    banner()

    parser = argparse.ArgumentParser(
        description="R3coon Phant0m — Port & Service Scanner"
    )
    parser.add_argument("-t", "--target",
                        required=True,
                        help="Target IP or hostname")
    parser.add_argument("-p", "--ports",
                        default="1-1024",
                        help="Port range e.g. 1-1000 or 22,80,443")
    parser.add_argument("--full",
                        action="store_true",
                        help="Scan all 65535 ports")
    parser.add_argument("--banner",
                        action="store_true",
                        help="Grab service banners")
    parser.add_argument("--threads",
                        type=int, default=100,
                        help="Number of threads (default 100)")
    parser.add_argument("--output",
                        help="Save report e.g. report.txt")
    parser.add_argument("--format",
                        choices=["txt", "json"],
                        default="txt",
                        help="Output format")

    args = parser.parse_args()

    # ── Authorization gate ─────────────────────────
    print("\033[93m[!] AUTHORIZATION CHECK\033[0m")
    print(f"    Target : {args.target}")
    confirm = input(
        "    Do you have permission to scan this target? [y/N]: "
    )
    if confirm.lower() != "y":
        print("\033[91m[!] Scan aborted — No authorization\033[0m")
        sys.exit(0)

    ip = resolve_target(args.target)
    ports = list(range(1, 65536)) if args.full \
        else parse_ports(args.ports)

    print(f"\n\033[93m[*] Target  : {args.target} ({ip})")
    print(f"[*] Ports   : {len(ports)} ports")
    print(f"[*] Threads : {args.threads}")
    print(f"[*] Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"[*] OS Hint : {os_hint(ip)}\033[0m\n")
    print("-" * 50)

    # ── Scan ───────────────────────────────────────
    with ThreadPoolExecutor(max_workers=args.threads) as ex:
        futures = [
            ex.submit(scan_port, ip, port, args.banner)
            for port in ports
        ]
        for f in as_completed(futures):
            pass

    # ── Summary ────────────────────────────────────
    open_ports = sorted(results, key=lambda x: x["port"])
    print("\n" + "=" * 50)
    print(f"\033[92m[✓] Scan complete — "
          f"{len(open_ports)} open port(s) found\033[0m")
    print("=" * 50)

    # ── Save report ────────────────────────────────
    if args.output:
        report = {
            "target": args.target,
            "ip": ip,
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "os_hint": os_hint(ip),
            "open_ports": open_ports
        }
        save_report(report, args.output, args.format)


if __name__ == "__main__":
    main()

