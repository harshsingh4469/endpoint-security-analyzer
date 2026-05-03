import hashlib
import os
import ssl
import socket
import datetime

# ── Known malware file hashes (MD5) — sample threat intel ──
MALWARE_HASHES = {
    "44d88612fea8a8f36de82e1278abb02f": {"name": "EICAR Test File",       "severity": "HIGH"},
    "e44d9b2048d3d1f8a4d6f37e2f4c36a9": {"name": "Mirai Botnet Sample",   "severity": "CRITICAL"},
    "b94f53e97855c94e185b4fd70de82b0b": {"name": "WannaCry Ransomware",   "severity": "CRITICAL"},
    "84c82835a5d21bbcf75a61706d8ab549": {"name": "Emotet Trojan",         "severity": "CRITICAL"},
    "a0f3a9b6c1e8d2f7b5c4e6d8a2f1b3c5": {"name": "Cobalt Strike Beacon", "severity": "HIGH"},
}

# ── Weak TLS/SSL ciphers ──
WEAK_CIPHERS = [
    "RC4", "DES", "3DES", "EXPORT", "NULL", "MD5", "SHA1"
]

def hash_file(filepath):
    """Compute MD5 hash of a file."""
    h = hashlib.md5()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None

def scan_files(directory):
    """Scan files in a directory for known malware hashes."""
    print(f"\n[*] Scanning files in: {directory}")
    results = []
    scanned = 0

    for root, dirs, files in os.walk(directory):
        # Skip system/hidden directories
        dirs[:] = [d for d in dirs if not d.startswith('.') and d not in
                   ['venv', '__pycache__', 'node_modules', 'Library']]
        for fname in files:
            if fname.startswith('.'):
                continue
            fpath = os.path.join(root, fname)
            fhash = hash_file(fpath)
            scanned += 1
            if fhash and fhash in MALWARE_HASHES:
                match = MALWARE_HASHES[fhash]
                print(f"  [MALWARE] {fpath} — {match['name']} [{match['severity']}]")
                results.append({
                    "file":     fpath,
                    "hash":     fhash,
                    "name":     match["name"],
                    "severity": match["severity"],
                })

    print(f"  [*] Scanned {scanned} files — {len(results)} threats found")
    return results, scanned

def check_tls(host, port=443):
    """Check TLS certificate and cipher strength."""
    print(f"\n[*] Checking TLS on {host}:{port}")
    result = {
        "host": host, "port": port,
        "supported": False,
        "version": None,
        "cipher": None,
        "weak": False,
        "expiry": None,
        "expired": False,
    }
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                result["supported"] = True
                result["version"]   = ssock.version()
                cipher = ssock.cipher()
                result["cipher"]    = cipher[0] if cipher else "Unknown"

                # Check for weak ciphers
                if cipher:
                    for weak in WEAK_CIPHERS:
                        if weak in cipher[0].upper():
                            result["weak"] = True
                            break

                # Check certificate expiry
                cert = ssock.getpeercert()
                if cert and "notAfter" in cert:
                    expiry = datetime.datetime.strptime(
                        cert["notAfter"], "%b %d %H:%M:%S %Y %Z"
                    )
                    result["expiry"]  = expiry.strftime("%Y-%m-%d")
                    result["expired"] = expiry < datetime.datetime.now()

        status = "WEAK" if result["weak"] else "OK"
        print(f"  [TLS {status}] {result['version']} — cipher: {result['cipher']}")
    except Exception as e:
        print(f"  [*] TLS check skipped: {e}")
    return result

def calculate_risk_score(scan_findings, malware_findings, tls_result):
    """Calculate overall endpoint risk score 0-100."""
    score = 100

    for f in scan_findings:
        if f["risk"] == "CRITICAL":
            score -= 20
        elif f["risk"] == "HIGH":
            score -= 10
        elif f["risk"] == "MED":
            score -= 5
        elif f["risk"] == "LOW":
            score -= 2

    for m in malware_findings:
        if m["severity"] == "CRITICAL":
            score -= 30
        elif m["severity"] == "HIGH":
            score -= 20

    if tls_result.get("weak"):
        score -= 10
    if tls_result.get("expired"):
        score -= 10
    if not tls_result.get("supported"):
        score -= 5

    return max(0, min(100, score))
