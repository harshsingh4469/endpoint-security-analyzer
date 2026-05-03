import nmap
import socket
import datetime

# ── Known vulnerable service versions (CVE-style) ──
VULNERABLE_SERVICES = {
    "vsftpd 2.3.4":     {"cve": "CVE-2011-2523", "severity": "CRITICAL", "desc": "Backdoor command execution"},
    "openssh 7.2":      {"cve": "CVE-2016-6515", "severity": "HIGH",     "desc": "DoS via crafted packets"},
    "apache 2.2":       {"cve": "CVE-2017-7679", "severity": "HIGH",     "desc": "Buffer overflow in mod_mime"},
    "microsoft-ds":     {"cve": "CVE-2017-0144", "severity": "CRITICAL", "desc": "EternalBlue SMB exploit"},
    "ms-wbt-server":    {"cve": "CVE-2019-0708", "severity": "CRITICAL", "desc": "BlueKeep RDP exploit"},
    "mysql 5.5":        {"cve": "CVE-2016-6662", "severity": "HIGH",     "desc": "Remote code execution"},
    "telnet":           {"cve": "CVE-1999-0619", "severity": "HIGH",     "desc": "Cleartext credential exposure"},
    "ftp":              {"cve": "CVE-1999-0499", "severity": "MED",      "desc": "Anonymous FTP access"},
}

# ── Risk weights per port ──
RISKY_PORTS = {
    21:   {"risk": "HIGH",     "reason": "FTP — cleartext credentials"},
    22:   {"risk": "LOW",      "reason": "SSH — encrypted but brute-force target"},
    23:   {"risk": "CRITICAL", "reason": "Telnet — cleartext protocol"},
    80:   {"risk": "MED",      "reason": "HTTP — unencrypted web traffic"},
    443:  {"risk": "LOW",      "reason": "HTTPS — encrypted web traffic"},
    445:  {"risk": "CRITICAL", "reason": "SMB — EternalBlue attack surface"},
    3306: {"risk": "HIGH",     "reason": "MySQL — exposed database port"},
    3389: {"risk": "CRITICAL", "reason": "RDP — BlueKeep attack surface"},
    5900: {"risk": "HIGH",     "reason": "VNC — remote access exposure"},
    8080: {"risk": "MED",      "reason": "HTTP alt — unencrypted"},
}

def scan_endpoint(target, ports="21,22,23,80,443,445,3306,3389,5900,8080"):
    print(f"\n[*] Scanning endpoint: {target}")
    print(f"[*] Ports: {ports}")

    nm = nmap.PortScanner()
    nm.scan(target, arguments=f"-sV -T4 --open -p {ports}")

    findings = []
    for host in nm.all_hosts():
        for proto in nm[host].all_protocols():
            for port in nm[host][proto].keys():
                info    = nm[host][proto][port]
                service = info["name"]
                version = info.get("version", "")
                state   = info["state"]

                # Check for known vulnerable versions
                svc_key = f"{service} {version}".lower().strip()
                vuln    = None
                for key, data in VULNERABLE_SERVICES.items():
                    if key in svc_key or service.lower() == key:
                        vuln = data
                        break

                risk = RISKY_PORTS.get(port, {}).get("risk", "LOW")
                reason = RISKY_PORTS.get(port, {}).get("reason", "Unknown service")

                finding = {
                    "port":    port,
                    "proto":   proto,
                    "state":   state,
                    "service": service,
                    "version": version,
                    "risk":    vuln["severity"] if vuln else risk,
                    "reason":  reason,
                    "cve":     vuln["cve"] if vuln else None,
                    "cve_desc": vuln["desc"] if vuln else None,
                }
                findings.append(finding)
                cve_str = f" [{vuln['cve']}]" if vuln else ""
                print(f"  [OPEN] {port}/{proto} — {service} {version} | {risk}{cve_str}")

    if not findings:
        print("  [*] No open ports found")

    return findings
