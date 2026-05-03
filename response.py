import datetime

# ── Remediation playbooks per risk type ──
REMEDIATION = {
    "CRITICAL": [
        "Isolate endpoint from network immediately",
        "Capture memory dump for forensic analysis",
        "Revoke all active sessions and credentials",
        "Notify security team and escalate to IR lead",
        "Preserve logs before any remediation actions",
    ],
    "HIGH": [
        "Restrict access to affected service",
        "Apply latest security patches immediately",
        "Enable enhanced logging on affected port",
        "Review access logs for unauthorized activity",
        "Schedule penetration test on affected service",
    ],
    "MED": [
        "Schedule patch within 72 hours",
        "Enable firewall rule to restrict access",
        "Monitor traffic on affected port",
        "Review service configuration for hardening",
    ],
    "LOW": [
        "Log and monitor for anomalous behaviour",
        "Review during next maintenance window",
        "Document in risk register",
    ],
}

PORT_REMEDIATION = {
    23:   "Disable Telnet immediately — replace with SSH (port 22)",
    21:   "Disable FTP — replace with SFTP or FTPS",
    445:  "Patch MS17-010 — disable SMBv1 via Group Policy",
    3389: "Patch CVE-2019-0708 — restrict RDP to VPN only",
    3306: "Bind MySQL to localhost — never expose to public internet",
    5900: "Disable VNC — use SSH tunnelling for remote access",
    8080: "Migrate to HTTPS on port 443 — disable plain HTTP",
}

def generate_response_plan(scan_findings, malware_findings, tls_result, score_before, score_after):
    """Generate a full incident response plan based on findings."""
    print("\n[*] Generating incident response plan...")

    actions = []
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Port-specific actions
    for f in scan_findings:
        remediation = PORT_REMEDIATION.get(f["port"])
        generic     = REMEDIATION.get(f["risk"], REMEDIATION["LOW"])
        actions.append({
            "type":        "PORT",
            "severity":    f["risk"],
            "finding":     f"Open port {f['port']}/{f['proto']} — {f['service']} {f['version']}",
            "cve":         f.get("cve"),
            "remediation": remediation if remediation else generic[0],
            "steps":       generic,
        })

    # Malware actions
    for m in malware_findings:
        actions.append({
            "type":        "MALWARE",
            "severity":    m["severity"],
            "finding":     f"Malware detected: {m['name']} in {m['file']}",
            "cve":         None,
            "remediation": "Quarantine file and run full system scan",
            "steps":       REMEDIATION["CRITICAL"],
        })

    # TLS actions
    if tls_result.get("weak"):
        actions.append({
            "type":        "TLS",
            "severity":    "HIGH",
            "finding":     f"Weak cipher detected: {tls_result.get('cipher')}",
            "cve":         None,
            "remediation": "Update TLS configuration — disable RC4, DES, 3DES, export ciphers",
            "steps":       REMEDIATION["HIGH"],
        })

    if tls_result.get("expired"):
        actions.append({
            "type":        "TLS",
            "severity":    "HIGH",
            "finding":     f"TLS certificate expired on {tls_result.get('expiry')}",
            "cve":         None,
            "remediation": "Renew TLS certificate immediately",
            "steps":       REMEDIATION["HIGH"],
        })

    # Sort by severity
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MED": 2, "LOW": 3}
    actions.sort(key=lambda x: sev_order.get(x["severity"], 4))

    breach_impact_before = 100 - score_before
    breach_impact_after  = 100 - score_after
    reduction_pct = round(
        (breach_impact_before - breach_impact_after) / max(breach_impact_before, 1) * 100
    )

    print(f"  [*] {len(actions)} response actions generated")
    print(f"  [*] Breach impact reduced by {reduction_pct}%")

    return {
        "timestamp":            timestamp,
        "actions":              actions,
        "score_before":         score_before,
        "score_after":          score_after,
        "breach_impact_before": breach_impact_before,
        "breach_impact_after":  breach_impact_after,
        "reduction_pct":        reduction_pct,
    }
