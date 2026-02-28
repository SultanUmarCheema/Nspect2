"""
nspect v2.5 — core/defenses.py
WAF detection, rate-limit validation, DDoS resilience testing,
header security analysis, and defense metrics collection.
"""
import re
import time
import threading
import statistics
from core.utils import info, ok, warn, err, run, curl, save, CFG_REF

# ── WAF fingerprints ─────────────────────────────────────────────────────────
WAF_SIGNATURES = {
    "Cloudflare":     ["cf-ray", "__cfduid", "cloudflare"],
    "AWS WAF":        ["awselb", "x-amzn-requestid", "x-amz-cf-id"],
    "Akamai":         ["akamai", "x-check-cacheable", "x-akamai-"],
    "Imperva/Incapsula": ["visid_incap", "incap_ses", "_incapsula_"],
    "Sucuri":         ["x-sucuri-id", "x-sucuri-cache"],
    "F5 BIG-IP":      ["bigipserver", "f5-"],
    "ModSecurity":    ["mod_security", "modsecurity"],
    "Barracuda":      ["barra_counter_session"],
    "Fortinet":       ["fortigate", "fortiweb"],
    "Nginx WAF":      ["x-nginx-cache"],
    "Fastly":         ["fastly-restarts", "x-fastly-"],
    "Radware":        ["x-rdwr-"],
}

# ── Payload test set for WAF bypass detection ─────────────────────────────────
WAF_TEST_PAYLOADS = [
    ("SQLi basic",       "?id=1'"),
    ("SQLi comment",     "?id=1--"),
    ("XSS basic",        "?q=<script>alert(1)</script>"),
    ("XSS encoded",      "?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
    ("Path traversal",   "?file=../../../../etc/passwd"),
    ("Command inject",   "?cmd=;id"),
    ("SSTI basic",       "?name={{7*7}}"),
    ("CRLF inject",      "?x=%0d%0aHeader:injected"),
]

# ── WAF detection ─────────────────────────────────────────────────────────────
def detect_waf(target_url: str, out_dir: str) -> dict:
    """
    Fingerprint WAF by analyzing response headers and cookies.
    Returns dict with waf_name, confidence, evidence.
    """
    info("Probing for WAF / CDN presence …")
    result = {"waf": "None detected", "confidence": "low", "evidence": []}

    out = run(
        f'curl -sk -I --max-time 10 "{target_url}" 2>&1',
        shell=True, silent=True
    )
    headers_raw = out.lower() if out else ""

    for waf, sigs in WAF_SIGNATURES.items():
        matched = [s for s in sigs if s in headers_raw]
        if matched:
            result["waf"] = waf
            result["confidence"] = "high" if len(matched) >= 2 else "medium"
            result["evidence"] = matched
            ok(f"WAF detected: {waf}  (confidence: {result['confidence']})")
            break

    # Test malicious payloads — look for 403/406/429/503 blocking
    blocked = 0
    bypassed = 0
    block_log = []
    for label, payload in WAF_TEST_PAYLOADS:
        url = f"{target_url}{payload}"
        resp = run(f'curl -sk -o /dev/null -w "%{{http_code}}" --max-time 8 "{url}" 2>&1',
                   shell=True, silent=True)
        code = (resp or "").strip()
        if code in ("403", "406", "429", "503"):
            blocked += 1
            block_log.append(f"BLOCKED ({code}): {label}")
        else:
            bypassed += 1
            block_log.append(f"PASSED  ({code}): {label}")

    result["payloads_blocked"] = blocked
    result["payloads_bypassed"] = bypassed
    result["payload_log"] = block_log

    report = "\n".join(block_log)
    save(f"WAF: {result['waf']}  confidence={result['confidence']}\n\n{report}",
         f"{out_dir}/waf_detection.txt")

    if blocked >= 6:
        ok(f"WAF blocking rate: {blocked}/{len(WAF_TEST_PAYLOADS)} — strong protection")
    elif blocked >= 3:
        warn(f"WAF blocking rate: {blocked}/{len(WAF_TEST_PAYLOADS)} — partial protection")
    else:
        err(f"WAF blocking rate: {blocked}/{len(WAF_TEST_PAYLOADS)} — weak/no WAF blocking")

    return result


# ── Rate-limit validation ─────────────────────────────────────────────────────
def validate_rate_limiting(target_url: str, out_dir: str,
                            rps: int = 10, duration: int = 30) -> dict:
    """
    Send controlled bursts to the target and measure:
    - Time-to-first-429
    - Response-time degradation
    - Whether rate limiting is enforced
    Non-disruptive: low RPS, short window.
    """
    info(f"Rate-limit validation: {rps} req/s for {duration}s (non-disruptive) …")
    results = {"429_triggered": False, "first_429_at": None,
               "response_times": [], "rate_limit_header": False}

    endpoint = f"{target_url}/login" if "login" not in target_url else target_url
    stop_flag = threading.Event()
    lock = threading.Lock()
    req_count = [0]
    resp_codes = []

    def fire():
        while not stop_flag.is_set():
            t0 = time.time()
            out = run(
                f'curl -sk -o /dev/null -w "%{{http_code}}|%{{time_total}}" '
                f'--max-time 5 "{endpoint}" 2>&1',
                shell=True, silent=True
            )
            elapsed = time.time() - t0
            parts = (out or "").strip().split("|")
            code = parts[0] if parts else "0"
            with lock:
                req_count[0] += 1
                resp_codes.append(code)
                results["response_times"].append(elapsed)
                if code == "429" and not results["429_triggered"]:
                    results["429_triggered"] = True
                    results["first_429_at"] = req_count[0]
            time.sleep(1.0 / rps)

    threads = [threading.Thread(target=fire, daemon=True) for _ in range(min(rps, 5))]
    for t in threads:
        t.start()
    time.sleep(duration)
    stop_flag.set()
    for t in threads:
        t.join(timeout=3)

    total = len(resp_codes)
    rate_429 = resp_codes.count("429") / max(total, 1) * 100
    avg_rt = statistics.mean(results["response_times"]) if results["response_times"] else 0
    max_rt = max(results["response_times"]) if results["response_times"] else 0

    # Check for rate-limit headers in a single request
    hdr_check = run(
        f'curl -sk -I --max-time 8 "{endpoint}" 2>&1',
        shell=True, silent=True
    ) or ""
    rl_headers = ["x-ratelimit", "retry-after", "x-rate-limit", "ratelimit-limit"]
    results["rate_limit_header"] = any(h in hdr_check.lower() for h in rl_headers)

    summary = (
        f"Total requests: {total}\n"
        f"429 responses: {resp_codes.count('429')} ({rate_429:.1f}%)\n"
        f"429 triggered: {results['429_triggered']}\n"
        f"First 429 at req#: {results.get('first_429_at', 'N/A')}\n"
        f"Rate-limit headers present: {results['rate_limit_header']}\n"
        f"Avg response time: {avg_rt:.3f}s\n"
        f"Max response time: {max_rt:.3f}s\n"
    )
    save(summary, f"{out_dir}/rate_limit_test.txt")

    if results["429_triggered"]:
        ok(f"Rate limiting ENFORCED — 429 at request #{results['first_429_at']}")
    else:
        warn("Rate limiting NOT triggered — endpoint may lack throttling controls")

    return results


# ── Account lockout detection ─────────────────────────────────────────────────
def test_account_lockout(target_url: str, out_dir: str,
                          username: str = "testuser@example.com",
                          max_attempts: int = 5) -> dict:
    """
    Send up to max_attempts bad-password requests and check for lockout signals.
    Uses a dummy credential — never brute-forces real passwords.
    """
    info(f"Account lockout test: {max_attempts} bad attempts for '{username}' …")
    results = {"lockout_detected": False, "lockout_at": None,
               "captcha_detected": False, "delay_observed": False}

    login_ep = f"{target_url}/api/auth/login"
    prev_rt = 0.0
    delays = []

    for i in range(1, max_attempts + 1):
        payload = f'{{"username":"{username}","password":"WrongPass{i}!"}}'
        out = run(
            f'curl -sk -o /tmp/nspect_lockout.txt -w "%{{http_code}}|%{{time_total}}" '
            f'-X POST -H "Content-Type: application/json" '
            f'-d \'{payload}\' --max-time 10 "{login_ep}" 2>&1',
            shell=True, silent=True
        ) or ""
        parts = out.strip().split("|")
        code = parts[0] if parts else "0"
        rt = float(parts[1]) if len(parts) > 1 else 0.0

        body = ""
        try:
            with open("/tmp/nspect_lockout.txt") as f:
                body = f.read().lower()
        except Exception:
            pass

        # Lockout signals
        lockout_signals = ["locked", "too many", "account disabled",
                           "temporarily blocked", "try again later"]
        if code in ("423", "429") or any(s in body for s in lockout_signals):
            results["lockout_detected"] = True
            results["lockout_at"] = i
            ok(f"Account lockout triggered after {i} attempt(s) — good!")
            break

        # CAPTCHA signals
        if any(s in body for s in ["captcha", "recaptcha", "challenge"]):
            results["captcha_detected"] = True
            ok("CAPTCHA challenge detected")

        # Progressive delay detection
        if prev_rt > 0 and rt > prev_rt * 1.5:
            delays.append(rt - prev_rt)
        prev_rt = rt

    results["delay_observed"] = len(delays) > 0
    if results["delay_observed"]:
        ok(f"Progressive delay observed (+{statistics.mean(delays):.2f}s avg)")

    if not results["lockout_detected"] and not results["captcha_detected"]:
        warn("No lockout or CAPTCHA after login attempts — brute-force risk!")

    save(str(results), f"{out_dir}/lockout_test.txt")
    return results


# ── HTTP Security Headers checker ─────────────────────────────────────────────
REQUIRED_HEADERS = {
    "strict-transport-security": {"min": "max-age=31536000", "severity": "HIGH"},
    "content-security-policy":   {"min": "default-src", "severity": "HIGH"},
    "x-frame-options":           {"min": "DENY|SAMEORIGIN", "severity": "MEDIUM"},
    "x-content-type-options":    {"min": "nosniff", "severity": "MEDIUM"},
    "referrer-policy":           {"min": "no-referrer|strict-origin", "severity": "LOW"},
    "permissions-policy":        {"min": "camera=", "severity": "LOW"},
    "x-xss-protection":          {"min": "0|1", "severity": "INFO"},
}

def check_security_headers(target_url: str, out_dir: str) -> dict:
    """Full HTTP security headers audit."""
    info("Auditing HTTP security headers …")
    raw = run(f'curl -sk -I --max-time 10 "{target_url}" 2>&1',
              shell=True, silent=True) or ""
    headers_lower = raw.lower()
    results = {"missing": [], "present": [], "misconfigured": []}

    for header, meta in REQUIRED_HEADERS.items():
        if header in headers_lower:
            results["present"].append(header)
            ok(f"  ✓ {header}")
        else:
            results["missing"].append({"header": header, "severity": meta["severity"]})
            sev = meta["severity"]
            if sev == "HIGH":
                err(f"  ✗ MISSING {header}  [{sev}]")
            else:
                warn(f"  ✗ MISSING {header}  [{sev}]")

    # CORS wildcard check
    if "access-control-allow-origin: *" in headers_lower:
        results["misconfigured"].append("CORS wildcard (Access-Control-Allow-Origin: *)")
        err("  ✗ CORS wildcard origin — HIGH risk")

    save(raw, f"{out_dir}/security_headers.txt")
    return results
