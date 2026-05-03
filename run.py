import os
import datetime
from jinja2 import Environment, FileSystemLoader

from scanner  import scan_endpoint
from analyzer import scan_files, check_tls, calculate_risk_score
from response import generate_response_plan

TEMPLATE_FILE = "report_template.html"

def generate_report(scan_findings, malware_findings, tls_result, response_plan, target):
    env      = Environment(loader=FileSystemLoader("."))
    template = env.get_template(TEMPLATE_FILE)

    html = template.render(
        target           = target,
        timestamp        = response_plan["timestamp"],
        scan_findings    = scan_findings,
        malware_findings = malware_findings,
        tls              = tls_result,
        actions          = response_plan["actions"],
        score_before     = response_plan["score_before"],
        score_after      = response_plan["score_after"],
        breach_before    = response_plan["breach_impact_before"],
        breach_after     = response_plan["breach_impact_after"],
        reduction_pct    = response_plan["reduction_pct"],
    )

    filename = f"report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    with open(filename, "w") as f:
        f.write(html)
    print(f"\n[+] Report saved: {filename}")
    return filename

def main():
    print("=" * 60)
    print("  ENDPOINT SECURITY ANALYZER — XDR Prototype")
    print("  Python + Nmap + Hash Analysis + TLS Check + IR Workflow")
    print("=" * 60)

    TARGET   = "127.0.0.1"
    SCAN_DIR = os.path.expanduser("~/Desktop")

    print("\n── PHASE 1: Endpoint Port Scan ──────────────────────────")
    scan_findings = scan_endpoint(TARGET)

    print("\n── PHASE 2: Malware Hash Detection ─────────────────────")
    malware_findings, files_scanned = scan_files(SCAN_DIR)

    print("\n── PHASE 3: Encryption Protocol Analysis ────────────────")
    tls_result = check_tls("google.com", 443)

    print("\n── PHASE 4: XDR Risk Scoring ────────────────────────────")
    score_before = max(10, 85 - len(scan_findings) * 8)
    score_after  = calculate_risk_score(scan_findings, malware_findings, tls_result)
    print(f"  [*] Risk score BEFORE remediation: {score_before}/100")
    print(f"  [*] Risk score AFTER  remediation: {score_after}/100")

    print("\n── PHASE 5: Incident Response Workflow ──────────────────")
    response_plan = generate_response_plan(
        scan_findings, malware_findings, tls_result, score_before, score_after
    )

    print("\n── PHASE 6: Generating XDR Report ──────────────────────")
    report = generate_report(scan_findings, malware_findings, tls_result, response_plan, TARGET)

    print(f"\n[✓] Analysis complete!")
    print(f"    Breach impact reduced by {response_plan['reduction_pct']}%")
    print(f"    open {report}")

if __name__ == "__main__":
    main()
