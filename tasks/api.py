"""
nspect v2.5 — tasks/api.py
OWASP API Security Top 10 test suite.
Each task probes a specific API security control:
  API.1  Broken Object Level Authorization (BOLA/IDOR)
  API.2  Broken Authentication
  API.3  Excessive Data Exposure
  API.4  Lack of Resources & Rate Limiting
  API.5  Broken Function Level Authorization
  API.6  Unrestricted Access to Sensitive Business Flows
  API.7  Server Side Request Forgery (API-layer)
  API.8  Security Misconfiguration
  API.9  Improper Inventory Management
  API.10 Unsafe Consumption of APIs
"""

import json
import re
from core.config import CFG, mark, task_dir, already_done
from core.utils  import info, ok, warn, err, task_hdr, run, curl, save


# ────────────────────────────────────────────────────────────────────────────
# API.1 — Broken Object Level Authorization (BOLA / IDOR)
# ────────────────────────────────────────────────────────────────────────────
def task_api_1():
    tid = "API.1"
    if already_done(tid): return
    task_hdr(tid, "Broken Object Level Authorization (BOLA/IDOR)")
    d = task_dir(tid)
    findings = []

    # Enumerate numeric object IDs across common API patterns
    api_patterns = [
        "/api/v1/users/{id}",
        "/api/v1/patients/{id}",
        "/api/v1/records/{id}",
        "/api/v1/documents/{id}",
        "/api/v2/accounts/{id}",
        "/api/orders/{id}",
        "/api/invoices/{id}",
        "/rest/users/{id}",
    ]

    auth_headers = []
    if CFG.token:
        auth_headers = ["-H", f"Authorization: Bearer {CFG.token}"]
    elif CFG.session_cookie:
        auth_headers = ["-H", f"Cookie: {CFG.session_cookie}"]

    auth_str = " ".join(auth_headers)

    for pattern in api_patterns:
        base_ep = f"{CFG.target_url}{pattern.replace('{id}', '1')}"
        bola_ep = f"{CFG.target_url}{pattern.replace('{id}', '2')}"

        r1 = curl(base_ep, extra_args=f"{auth_str} -o /tmp/api1_r1.txt -w '%{{http_code}}'",
                  silent=True)
        r2 = curl(bola_ep, extra_args=f"{auth_str} -o /tmp/api1_r2.txt -w '%{{http_code}}'",
                  silent=True)

        code1 = (r1 or "").strip()
        code2 = (r2 or "").strip()

        if code2 in ("200", "201"):
            vuln_msg = f"POTENTIAL BOLA: {bola_ep} returned {code2} (cross-object access)"
            findings.append(vuln_msg)
            err(f"  {vuln_msg}")
        elif code2 in ("401", "403"):
            ok(f"  Access control enforced on {pattern}")
        else:
            info(f"  {pattern} → {code2} (ID=2)")

    # Fuzzing UUIDs
    uuid_ep = f"{CFG.target_url}/api/v1/users/550e8400-e29b-41d4-a716-446655440000"
    out = curl(uuid_ep, extra_args=f"{auth_str} -w '%{{http_code}}'", silent=True)
    code = (out or "").strip()
    if code == "200":
        findings.append(f"UUID-based BOLA: {uuid_ep} returned 200")
        err(f"  UUID BOLA: {uuid_ep}")

    save("\n".join(findings) or "No BOLA found.", f"{d}/bola_results.txt")

    if findings:
        mark(tid, "FAIL", "; ".join(findings), "CRITICAL", 9.1,
             "Direct object reference returned data across user boundaries")
    else:
        mark(tid, "PASS", "No BOLA/IDOR found in probed endpoints", "INFO", 0.0)


# ────────────────────────────────────────────────────────────────────────────
# API.2 — Broken Authentication
# ────────────────────────────────────────────────────────────────────────────
def task_api_2():
    tid = "API.2"
    if already_done(tid): return
    task_hdr(tid, "Broken Authentication")
    d = task_dir(tid)
    findings = []

    auth_endpoints = [
        "/api/auth/login", "/api/v1/auth/token", "/oauth/token",
        "/auth/login", "/api/login", "/api/authenticate"
    ]

    for ep in auth_endpoints:
        url = f"{CFG.target_url}{ep}"

        # 1. Test with blank credentials
        out = run(
            f'curl -sk -X POST -H "Content-Type: application/json" '
            f'-d \'{{"username":"","password":""}}\' -w "%{{http_code}}" '
            f'-o /dev/null --max-time 8 "{url}"',
            shell=True, silent=True
        )
        code = (out or "").strip()
        if code in ("200", "201"):
            findings.append(f"Blank credentials accepted at {ep}")
            err(f"  CRITICAL: blank creds → {code} at {ep}")

        # 2. No rate limiting on login
        codes = []
        for _ in range(6):
            c = run(
                f'curl -sk -X POST -H "Content-Type: application/json" '
                f'-d \'{{"username":"test@test.com","password":"wrong{_}"}}\' '
                f'-w "%{{http_code}}" -o /dev/null --max-time 5 "{url}"',
                shell=True, silent=True
            )
            codes.append((c or "").strip())
        if "429" not in codes and "423" not in codes:
            findings.append(f"No rate limiting on {ep} — {codes}")
            warn(f"  No rate limit after 6 attempts at {ep}")
        else:
            ok(f"  Rate limit enforced at {ep}")

    # 3. Token without expiry check
    if CFG.token:
        parts = CFG.token.split(".")
        if len(parts) == 3:
            try:
                import base64
                payload = parts[1] + "=="
                decoded = json.loads(base64.urlsafe_b64decode(payload).decode())
                if "exp" not in decoded:
                    findings.append("JWT has no expiry (exp claim missing)")
                    warn("  JWT token has no expiry claim!")
                else:
                    ok(f"  JWT expiry present: {decoded['exp']}")
            except Exception:
                pass

    save("\n".join(findings) or "Authentication controls appear adequate.", f"{d}/auth_results.txt")
    if findings:
        mark(tid, "FAIL", "; ".join(findings), "HIGH", 8.5,
             "Authentication weaknesses allow unauthorized access")
    else:
        mark(tid, "PASS", "Authentication controls appear adequate", "INFO", 0.0)


# ────────────────────────────────────────────────────────────────────────────
# API.3 — Excessive Data Exposure
# ────────────────────────────────────────────────────────────────────────────
def task_api_3():
    tid = "API.3"
    if already_done(tid): return
    task_hdr(tid, "Excessive Data Exposure")
    d = task_dir(tid)
    findings = []

    sensitive_patterns = [
        r'"password"\s*:', r'"passwd"\s*:', r'"secret"\s*:',
        r'"ssn"\s*:', r'"social_security"\s*:', r'"credit_card"\s*:',
        r'"cvv"\s*:', r'"dob"\s*:', r'"date_of_birth"\s*:',
        r'"mrn"\s*:', r'"medical_record"\s*:', r'"diagnosis"\s*:',
        r'"access_key"\s*:', r'"aws_secret"\s*:', r'"private_key"\s*:',
        r'"api_key"\s*:', r'"token"\s*:', r'"refresh_token"\s*:',
    ]

    probe_ends = [
        "/api/v1/profile", "/api/v1/me", "/api/v1/user",
        "/api/v2/profile", "/api/users/me", "/api/account",
        "/api/v1/dashboard", "/api/v1/settings",
    ]

    auth_str = ""
    if CFG.token:
        auth_str = f'-H "Authorization: Bearer {CFG.token}"'
    elif CFG.session_cookie:
        auth_str = f'-H "Cookie: {CFG.session_cookie}"'

    for ep in probe_ends:
        url = f"{CFG.target_url}{ep}"
        body = run(f'curl -sk {auth_str} --max-time 8 "{url}"',
                   shell=True, silent=True) or ""
        if not body:
            continue
        for pat in sensitive_patterns:
            if re.search(pat, body, re.I):
                findings.append(f"Sensitive field '{pat}' exposed in {ep}")
                err(f"  SENSITIVE DATA in {ep}: {pat}")
                break
        else:
            ok(f"  No sensitive fields detected in {ep}")

    save("\n".join(findings) or "No excessive data exposure found.", f"{d}/data_exposure.txt")
    if findings:
        mark(tid, "FAIL", "; ".join(findings), "HIGH", 7.5,
             "API responses contain sensitive fields not needed by client")
    else:
        mark(tid, "PASS", "No excessive data exposure detected", "INFO", 0.0)


# ────────────────────────────────────────────────────────────────────────────
# API.4 — Lack of Resources & Rate Limiting
# ────────────────────────────────────────────────────────────────────────────
def task_api_4():
    tid = "API.4"
    if already_done(tid): return
    task_hdr(tid, "Lack of Resources & Rate Limiting")
    d = task_dir(tid)

    from core.defenses import validate_rate_limiting
    result = validate_rate_limiting(CFG.target_url, d, rps=10, duration=20)

    # Also check for missing pagination limits
    findings = []
    bulk_ep = f"{CFG.target_url}/api/v1/users?limit=99999&page=1"
    out = run(f'curl -sk -o /dev/null -w "%{{http_code}}|%{{size_download}}" '
              f'--max-time 10 "{bulk_ep}"',
              shell=True, silent=True) or ""
    parts = out.split("|")
    code = parts[0] if parts else "0"
    size = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0

    if code == "200" and size > 100_000:
        findings.append(f"Unbounded query: /users?limit=99999 returned {size} bytes")
        warn(f"  Unbounded resource: {size} bytes returned for limit=99999")
    elif code == "200":
        info(f"  Bulk endpoint returned {size} bytes (may need manual review)")

    if not result["429_triggered"]:
        findings.append("No rate limiting detected on target endpoints")

    save(str(result) + "\n" + "\n".join(findings), f"{d}/rate_limit.txt")
    if findings:
        mark(tid, "FAIL", "; ".join(findings), "MEDIUM", 5.3,
             "Insufficient rate limiting allows resource exhaustion")
    else:
        mark(tid, "PASS", "Rate limiting appears to be in place", "INFO", 0.0)


# ────────────────────────────────────────────────────────────────────────────
# API.5 — Broken Function Level Authorization
# ────────────────────────────────────────────────────────────────────────────
def task_api_5():
    tid = "API.5"
    if already_done(tid): return
    task_hdr(tid, "Broken Function Level Authorization")
    d = task_dir(tid)
    findings = []

    # Admin/privileged endpoints accessible to regular user token
    admin_eps = [
        "/api/v1/admin", "/api/admin/users", "/api/v1/admin/settings",
        "/api/v1/users/all", "/api/management/config", "/api/internal/",
        "/api/v1/reports/all", "/api/v1/audit-log", "/api/v1/system/info",
        "/admin/api/", "/api/superadmin", "/api/v1/admin/dashboard",
        "/.well-known/admin", "/api/v1/debug",
    ]

    auth_str = ""
    if CFG.token:
        auth_str = f'-H "Authorization: Bearer {CFG.token}"'
    elif CFG.session_cookie:
        auth_str = f'-H "Cookie: {CFG.session_cookie}"'

    for ep in admin_eps:
        url = f"{CFG.target_url}{ep}"
        code = run(f'curl -sk {auth_str} -o /dev/null -w "%{{http_code}}" '
                   f'--max-time 8 "{url}"',
                   shell=True, silent=True) or "0"
        code = code.strip()
        if code in ("200", "201"):
            findings.append(f"Admin endpoint accessible: {ep} ({code})")
            err(f"  PRIVESC: {ep} returned {code} with user token")
        elif code in ("401", "403"):
            ok(f"  {ep} → {code} (protected)")
        else:
            info(f"  {ep} → {code}")

    # Test HTTP method override
    override_ep = f"{CFG.target_url}/api/v1/users/1"
    out = run(
        f'curl -sk -X DELETE {auth_str} -H "X-HTTP-Method-Override: DELETE" '
        f'-o /dev/null -w "%{{http_code}}" --max-time 8 "{override_ep}"',
        shell=True, silent=True
    ) or "0"
    if out.strip() in ("200", "204"):
        findings.append(f"HTTP method override DELETE succeeded on {override_ep}")
        err(f"  Method override DELETE accepted!")

    save("\n".join(findings) or "No broken function level authorization found.", f"{d}/function_auth.txt")
    if findings:
        mark(tid, "FAIL", "; ".join(findings), "HIGH", 8.1,
             "Admin/privileged API functions accessible to regular users")
    else:
        mark(tid, "PASS", "Function level authorization appears enforced", "INFO", 0.0)


# ────────────────────────────────────────────────────────────────────────────
# API.6 — Unrestricted Access to Sensitive Business Flows
# ────────────────────────────────────────────────────────────────────────────
def task_api_6():
    tid = "API.6"
    if already_done(tid): return
    task_hdr(tid, "Unrestricted Access to Sensitive Business Flows")
    d = task_dir(tid)
    findings = []

    auth_str = f'-H "Authorization: Bearer {CFG.token}"' if CFG.token else ""

    # Test mass account creation (abuse of registration)
    reg_ep = f"{CFG.target_url}/api/v1/auth/register"
    codes = []
    for i in range(5):
        out = run(
            f'curl -sk -X POST -H "Content-Type: application/json" '
            f'-d \'{{"email":"bot{i}@test.com","password":"P@ss{i}word!"}}\' '
            f'{auth_str} -w "%{{http_code}}" -o /dev/null --max-time 8 "{reg_ep}"',
            shell=True, silent=True
        )
        codes.append((out or "").strip())
    if codes.count("200") + codes.count("201") >= 4:
        findings.append(f"Mass registration allowed: {codes.count('200')+codes.count('201')}/5 succeeded — no bot protection")
        warn("  No bot protection on registration endpoint")

    # Test coupon/promo abuse
    coupon_ep = f"{CFG.target_url}/api/v1/promotions/apply"
    for promo in ["DISCOUNT100", "FREE100", "ADMIN_OVERRIDE", "TEST_FREE"]:
        out = run(
            f'curl -sk -X POST -H "Content-Type: application/json" '
            f'{auth_str} -d \'{{"code":"{promo}"}}\' '
            f'-w "%{{http_code}}" -o /dev/null --max-time 8 "{coupon_ep}"',
            shell=True, silent=True
        )
        code = (out or "").strip()
        if code in ("200", "201"):
            findings.append(f"Promo code '{promo}' accepted without validation")
            warn(f"  Promo abuse: {promo} → {code}")

    save("\n".join(findings) or "No unrestricted business flow abuse found.", f"{d}/business_flow.txt")
    if findings:
        mark(tid, "FAIL", "; ".join(findings), "HIGH", 7.2,
             "Sensitive business flows lack bot/abuse protection")
    else:
        mark(tid, "PASS", "Business flow controls appear adequate", "INFO", 0.0)


# ────────────────────────────────────────────────────────────────────────────
# API.7 — Server Side Request Forgery (API layer)
# ────────────────────────────────────────────────────────────────────────────
def task_api_7():
    tid = "API.7"
    if already_done(tid): return
    task_hdr(tid, "Server Side Request Forgery — API Layer")
    d = task_dir(tid)
    findings = []

    auth_str = f'-H "Authorization: Bearer {CFG.token}"' if CFG.token else ""

    # Common API SSRF vectors
    ssrf_payloads = [
        ("url param",     f"{CFG.target_url}/api/v1/fetch?url=http://169.254.169.254/latest/meta-data/"),
        ("webhook",       f"{CFG.target_url}/api/v1/webhooks"),
        ("import url",    f"{CFG.target_url}/api/v1/import?source=http://169.254.169.254/"),
        ("avatar url",    f"{CFG.target_url}/api/v1/users/avatar"),
        ("proxy",         f"{CFG.target_url}/api/v1/proxy?target=http://169.254.169.254/"),
    ]

    for label, url in ssrf_payloads:
        out = run(f'curl -sk {auth_str} -w "%{{http_code}}" -o /tmp/api7_ssrf.txt '
                  f'--max-time 8 "{url}"', shell=True, silent=True) or ""
        code = out.strip()
        body = ""
        try:
            with open("/tmp/api7_ssrf.txt") as f:
                body = f.read()
        except Exception:
            pass
        imds_signs = ["ami-id", "instance-id", "iam/security-credentials", "AccessKeyId"]
        if any(s in body for s in imds_signs):
            findings.append(f"SSRF→IMDS via {label}: {url}")
            err(f"  CRITICAL SSRF: {label} leaked IMDS data!")
        elif code == "200":
            info(f"  {label} → 200 (review body manually)")

    # POST-body SSRF
    ssrf_post_eps = [
        "/api/v1/webhooks", "/api/v1/integrations", "/api/v1/import"
    ]
    for ep in ssrf_post_eps:
        out = run(
            f'curl -sk -X POST -H "Content-Type: application/json" '
            f'{auth_str} -d \'{{"url":"http://169.254.169.254/latest/meta-data/"}}\' '
            f'-w "%{{http_code}}" -o /tmp/api7_post.txt --max-time 8 '
            f'"{CFG.target_url}{ep}"',
            shell=True, silent=True
        ) or ""
        try:
            with open("/tmp/api7_post.txt") as f:
                body = f.read()
        except Exception:
            body = ""
        if any(s in body for s in ["ami-id", "instance-id", "AccessKeyId"]):
            findings.append(f"POST SSRF→IMDS at {ep}")
            err(f"  CRITICAL POST SSRF at {ep}")

    save("\n".join(findings) or "No API SSRF found.", f"{d}/ssrf.txt")
    if findings:
        mark(tid, "FAIL", "; ".join(findings), "CRITICAL", 9.8,
             "API accepts attacker-controlled URLs, enabling SSRF to IMDS")
    else:
        mark(tid, "PASS", "No API SSRF vectors found", "INFO", 0.0)


# ────────────────────────────────────────────────────────────────────────────
# API.8 — Security Misconfiguration
# ────────────────────────────────────────────────────────────────────────────
def task_api_8():
    tid = "API.8"
    if already_done(tid): return
    task_hdr(tid, "Security Misconfiguration")
    d = task_dir(tid)
    findings = []

    from core.defenses import check_security_headers
    hdr_results = check_security_headers(CFG.target_url, d)
    findings += [f"Missing header: {m['header']} [{m['severity']}]"
                 for m in hdr_results.get("missing", [])
                 if m["severity"] in ("HIGH", "MEDIUM")]

    # Debug endpoints
    debug_eps = [
        "/api/debug", "/api/v1/debug", "/api/health?debug=true",
        "/api/__debug__", "/api/v1/internal/debug",
        "/api/swagger", "/api/swagger-ui", "/swagger-ui.html",
        "/api/docs", "/api/openapi.json", "/api/v1/spec",
        "/api/graphql", "/graphql?query={__schema{types{name}}}",
    ]

    for ep in debug_eps:
        code = run(f'curl -sk -o /dev/null -w "%{{http_code}}" --max-time 8 '
                   f'"{CFG.target_url}{ep}"',
                   shell=True, silent=True) or "0"
        code = code.strip()
        if code in ("200", "201"):
            if "swagger" in ep or "openapi" in ep or "spec" in ep or "docs" in ep:
                warn(f"  API docs exposed: {ep} ({code})")
                findings.append(f"API documentation accessible: {ep}")
            elif "debug" in ep or "graphql" in ep:
                err(f"  Debug/GraphQL exposed: {ep} ({code})")
                findings.append(f"Debug endpoint exposed: {ep}")

    # Verbose error check
    err_out = run(
        f'curl -sk -X POST -H "Content-Type: application/json" '
        f'-d "{{notjson" --max-time 8 "{CFG.target_url}/api/v1/login"',
        shell=True, silent=True
    ) or ""
    stack_signs = ["stack", "traceback", "at line", "exception", "Error:", "TypeError"]
    if any(s in err_out for s in stack_signs):
        findings.append("Verbose stack trace in error responses")
        warn("  Stack trace detected in error response")

    save("\n".join(findings) or "No security misconfigurations found.", f"{d}/misconfig.txt")
    if findings:
        mark(tid, "FAIL", "; ".join(findings), "MEDIUM", 5.8,
             "API misconfiguration exposes debug info or lacks security headers")
    else:
        mark(tid, "PASS", "No major misconfigurations found", "INFO", 0.0)


# ────────────────────────────────────────────────────────────────────────────
# API.9 — Improper Inventory Management
# ────────────────────────────────────────────────────────────────────────────
def task_api_9():
    tid = "API.9"
    if already_done(tid): return
    task_hdr(tid, "Improper Inventory Management")
    d = task_dir(tid)
    findings = []

    # Search for old/deprecated API versions
    versions = ["v1", "v2", "v3", "v4", "beta", "alpha", "legacy",
                "old", "v1.0", "v2.0", "2023", "2024"]
    deprecated = []

    for v in versions:
        ep = f"{CFG.target_url}/api/{v}/health"
        code = run(f'curl -sk -o /dev/null -w "%{{http_code}}" --max-time 6 "{ep}"',
                   shell=True, silent=True) or "0"
        code = code.strip()
        if code in ("200", "201", "204"):
            deprecated.append(f"/api/{v}/ → {code}")
            info(f"  API version found: /api/{v}/ ({code})")

    if len(deprecated) > 2:
        findings.append(f"Multiple API versions active: {', '.join(deprecated)}")
        warn(f"  {len(deprecated)} API versions active — old versions may be unpatched")

    # Check for exposed API changelog / version info
    info_eps = [
        "/api/version", "/api/v1/version", "/api/changelog",
        "/api/v1/status", "/api/info",
    ]
    for ep in info_eps:
        body = run(f'curl -sk --max-time 6 "{CFG.target_url}{ep}"',
                   shell=True, silent=True) or ""
        if body and len(body) > 10:
            version_hints = re.findall(r'["\']version["\']\s*:\s*["\']([^"\']+)', body)
            if version_hints:
                info(f"  API version disclosed at {ep}: {version_hints}")
                findings.append(f"Version info at {ep}: {version_hints}")

    save("\n".join(findings) or "API inventory appears managed.", f"{d}/inventory.txt")
    if findings:
        mark(tid, "FAIL", "; ".join(findings), "MEDIUM", 4.8,
             "Old/deprecated API versions active or version info exposed")
    else:
        mark(tid, "PASS", "API inventory appears well managed", "INFO", 0.0)


# ────────────────────────────────────────────────────────────────────────────
# API.10 — Unsafe Consumption of APIs (Third-party)
# ────────────────────────────────────────────────────────────────────────────
def task_api_10():
    tid = "API.10"
    if already_done(tid): return
    task_hdr(tid, "Unsafe Consumption of APIs")
    d = task_dir(tid)
    findings = []

    # Check for third-party API integrations exposed in JS
    js_body = run(f'curl -sk --max-time 10 "{CFG.target_url}"',
                  shell=True, silent=True) or ""
    third_party_apis = [
        ("Stripe",       r'stripe\.com/v\d'),
        ("Twilio",       r'twilio\.com'),
        ("SendGrid",     r'sendgrid\.com'),
        ("PayPal",       r'paypal\.com/v\d'),
        ("Salesforce",   r'salesforce\.com'),
        ("Firebase",     r'firebaseapp\.com'),
        ("HubSpot",      r'hubspot\.com'),
        ("Slack",        r'slack\.com/api'),
    ]
    for name, pat in third_party_apis:
        if re.search(pat, js_body, re.I):
            findings.append(f"Third-party API {name} integration detected")
            info(f"  Third-party API: {name} integration found")

    # Check for hardcoded third-party keys/tokens in JS
    key_patterns = [
        (r'sk_live_[A-Za-z0-9]{24,}',  "Stripe live key"),
        (r'sk_test_[A-Za-z0-9]{24,}',  "Stripe test key"),
        (r'AC[a-z0-9]{32}',             "Twilio Account SID"),
        (r'SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}', "SendGrid API key"),
        (r'AIza[0-9A-Za-z\-_]{35}',     "Google API key"),
        (r'AKIA[0-9A-Z]{16}',           "AWS Access Key ID"),
    ]
    for pat, name in key_patterns:
        m = re.search(pat, js_body)
        if m:
            findings.append(f"HARDCODED KEY in page source: {name}")
            err(f"  CRITICAL: {name} found in page source!")

    # Check if API calls to third parties validate responses
    # (heuristic: look for lack of try/catch around fetch in inline JS)
    js_snippets = re.findall(r'fetch\([^)]+\)', js_body)
    if js_snippets:
        info(f"  {len(js_snippets)} fetch() calls detected in page source")

    save("\n".join(findings) or "No third-party API security issues found.", f"{d}/third_party.txt")
    if findings:
        severity = "CRITICAL" if any("KEY" in f or "key" in f for f in findings) else "MEDIUM"
        cvss = 9.0 if severity == "CRITICAL" else 5.0
        mark(tid, "FAIL", "; ".join(findings), severity, cvss,
             "Hardcoded third-party API keys or unsafe integrations detected")
    else:
        mark(tid, "PASS", "No third-party API security issues found", "INFO", 0.0)


# ── Export ────────────────────────────────────────────────────────────────────
API_TASKS = {
    "API.1":  task_api_1,
    "API.2":  task_api_2,
    "API.3":  task_api_3,
    "API.4":  task_api_4,
    "API.5":  task_api_5,
    "API.6":  task_api_6,
    "API.7":  task_api_7,
    "API.8":  task_api_8,
    "API.9":  task_api_9,
    "API.10": task_api_10,
}
