"""
nspect - tasks/recon.py
FDA Scope Section 1: Reconnaissance & Attack Surface (Tasks 1.1 – 1.8)
"""

import os
import re
from core.utils import (info, ok, warn, err, task_hdr, run, curl,
                        save, append_save, extract_jwt, check_tool, ts)
from core.config import CFG, mark, task_dir, already_done


# ─── 1.1 Passive Recon ──────────────────────────────────────────────────────────
def task_1_1():
    if already_done("1.1"):
        ok("1.1 already done (resume mode)"); return
    task_hdr("1.1", "Passive Reconnaissance / OSINT", "CRITICAL")
    d = task_dir("1.1")
    t = CFG.target_host
    url = CFG.target_url
    findings = []

    # WHOIS
    if check_tool("whois"):
        run(["whois", t], outfile=f"{d}/whois.txt", timeout=30)
    else:
        warn("whois not installed")

    # DNS records
    for rec in ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]:
        run(["dig", t, rec, "+short"], outfile=f"{d}/dns_{rec}.txt", timeout=15, silent=True)

    # Certificate transparency — crt.sh
    info("Querying crt.sh (cert transparency)…")
    out, _ = curl(f"https://crt.sh/?q=%25.{t}&output=json", timeout=20, silent=True)
    if out and "name_value" in out:
        subs = list(set(re.findall(r'"name_value"\s*:\s*"([^"]+)"', out)))
        subs = [s for s in subs if '*' not in s]
        CFG.subdomains.extend(subs)
        save("\n".join(subs), f"{d}/crtsh_subdomains.txt")
        ok(f"crt.sh: found {len(subs)} subdomains")
        if subs:
            findings.append(f"Found {len(subs)} subdomains via cert transparency")

    # Subdomain enumeration
    for tool, cmd in [
        ("amass",    ["amass", "enum", "-passive", "-d", t, "-o", f"{d}/amass_subs.txt"]),
        ("sublist3r",["python3", "-m", "sublist3r", "-d", t, "-o", f"{d}/sublist3r_subs.txt"]),
    ]:
        if check_tool(tool):
            run(cmd, timeout=180)
        else:
            warn(f"{tool} not found — skipping")

    # AWS header fingerprinting
    info("Checking AWS/CloudFront fingerprints…")
    hdr_out, _ = curl(url, extra_args=["-I"], timeout=20, silent=True)
    aws_hdrs = [h for h in ["x-amz-request-id", "x-amz-cf-id", "x-cache",
                              "x-amz-id-2", "server: amazons3", "cloudfront"] if h.lower() in hdr_out.lower()]
    if aws_hdrs:
        ok(f"AWS/CloudFront confirmed: {aws_hdrs}")
        findings.append(f"AWS infrastructure fingerprinted via headers: {aws_hdrs}")
    save(hdr_out, f"{d}/http_headers_initial.txt")

    # Find S3 bucket mentions in page source
    page_out, _ = curl(url, timeout=20, silent=True)
    s3_urls = re.findall(r'([a-zA-Z0-9._-]+\.s3[.-][a-zA-Z0-9._-]*\.amazonaws\.com[/a-zA-Z0-9._-]*)', page_out)
    if s3_urls:
        ok(f"S3 URLs in page source: {s3_urls}")
        CFG.s3_buckets.extend([u.split(".s3")[0] for u in s3_urls])
        findings.append(f"S3 bucket references in page source: {s3_urls}")
    save(page_out, f"{d}/page_source.txt")

    # Shodan hint (informational)
    info(f"[Manual] Check: https://www.shodan.io/search?query=hostname%3A{t}")
    info(f"[Manual] Check: https://securitytrails.com/domain/{t}/history/a")

    status = "FAIL" if findings else "PASS"
    mark("1.1", status, "; ".join(findings) if findings else "No passive recon exposures found",
         severity="INFO" if not findings else "HIGH")
    ok("Task 1.1 complete")


# ─── 1.2 Port Scan ──────────────────────────────────────────────────────────────
def task_1_2():
    if already_done("1.2"): ok("1.2 already done"); return
    task_hdr("1.2", "Port Scanning & Service Enumeration", "CRITICAL")
    d = task_dir("1.2")
    t = CFG.target_host
    findings = []

    if not check_tool("nmap"):
        err("nmap not installed — cannot run task 1.2")
        mark("1.2", "ERROR", "nmap missing")
        return

    # Full TCP scan
    run(["nmap", "-sV", "-sC", "-p-", "--open", "-T4",
         "-oN", f"{d}/nmap_full.txt", "-oX", f"{d}/nmap_full.xml", t], timeout=600)

    # UDP top ports
    run(["nmap", "-sU", "--top-ports", "100", "-T4",
         "-oN", f"{d}/nmap_udp.txt", t], timeout=300)

    # AWS-critical ports check
    critical_ports = [3306, 5432, 27017, 6379, 9200, 8080, 8443, 4848, 9090]
    run(["nmap", "-p", ",".join(map(str, critical_ports)), "-sV",
         "-oN", f"{d}/nmap_critical_ports.txt", t], timeout=120)

    # Parse results for critical findings
    nmap_out = ""
    nf = f"{d}/nmap_full.txt"
    if os.path.exists(nf):
        nmap_out = open(nf).read()

    critical_open = []
    for port, svc in {3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB",
                      6379: "Redis", 9200: "Elasticsearch", 22: "SSH"}.items():
        if f"{port}/tcp" in nmap_out and "open" in nmap_out:
            match = re.search(rf"({port}/tcp\s+open\s+[^\n]+)", nmap_out)
            if match:
                critical_open.append(match.group(1).strip())
                findings.append(f"OPEN: {svc} port {port}")

    if critical_open:
        warn(f"Critical open ports: {critical_open}")
        save("\n".join(critical_open), f"{d}/critical_open_ports.txt")

    # Live auto-reporting from nmap XML
    if CFG.report:
        xml_ports = CFG.report.parse_nmap_xml(f"{d}/nmap_full.xml")
        if xml_ports:
            CFG.report.nmap_result(
                xml_ports,
                task_id="1.2",
                extra_evidence=[f"{d}/nmap_full.txt", f"{d}/nmap_full.xml"],
            )
        for item in critical_open:
            CFG.report.add_finding(
                task_id="1.2",
                title="Critical Service Exposure",
                severity="HIGH",
                description=item,
                evidence_files=[f"{d}/nmap_full.txt", f"{d}/critical_open_ports.txt"],
            )

    status = "FAIL" if findings else "PASS"
    mark("1.2", status, "; ".join(findings) if findings else "No unexpected ports open",
         severity="CRITICAL" if any("3306" in f or "5432" in f for f in findings) else "HIGH",
         cvss=9.8 if findings else 0.0)
    ok("Task 1.2 complete")


# ─── 1.3 TLS/SSL ────────────────────────────────────────────────────────────────
def task_1_3():
    if already_done("1.3"): ok("1.3 already done"); return
    task_hdr("1.3", "TLS/SSL Configuration Audit", "CRITICAL")
    d = task_dir("1.3")
    t = CFG.target_host
    findings = []

    # testssl.sh — most comprehensive
    if check_tool("testssl.sh") or os.path.exists("/usr/local/bin/testssl.sh"):
        tssl = "testssl.sh" if check_tool("testssl.sh") else "/usr/local/bin/testssl.sh"
        run([tssl, "--color", "0", "--logfile", f"{d}/testssl.txt",
             "--jsonfile", f"{d}/testssl.json", CFG.target_url], timeout=300)
        tssl_out = open(f"{d}/testssl.txt").read() if os.path.exists(f"{d}/testssl.txt") else ""
        for vuln in ["VULNERABLE", "TLSv1 offered", "TLSv1.1 offered", "BEAST", "POODLE",
                     "HEARTBLEED", "ROBOT", "LUCKY13", "RC4", "EXPORT", "CRIME", "BREACH"]:
            if vuln in tssl_out:
                findings.append(f"testssl: {vuln}")
    else:
        warn("testssl.sh not found — falling back to sslscan + openssl")

    # sslscan
    if check_tool("sslscan"):
        run(["sslscan", "--no-colour", t], outfile=f"{d}/sslscan.txt", timeout=60)
        ss_out = open(f"{d}/sslscan.txt").read() if os.path.exists(f"{d}/sslscan.txt") else ""
        for weak in ["TLSv1.0", "TLSv1.1", "SSLv3", "SSLv2", "RC4", "NULL", "EXPORT"]:
            if weak in ss_out and "Accepted" in ss_out:
                findings.append(f"sslscan: {weak} accepted")

    # openssl quick checks
    for check, cmd in [
        ("TLSv1.0", ["openssl", "s_client", "-tls1", "-connect", f"{t}:443"]),
        ("TLSv1.1", ["openssl", "s_client", "-tls1_1", "-connect", f"{t}:443"]),
    ]:
        out, rc = run(cmd, timeout=10, silent=True)
        if "Cipher is" in out and "no cipher" not in out.lower():
            findings.append(f"openssl: {check} accepted")

    # Certificate expiry check
    out, _ = run(["openssl", "s_client", "-connect", f"{t}:443"],
                  timeout=10, silent=True)
    save(out, f"{d}/openssl_cert.txt")

    status = "FAIL" if findings else "PASS"
    mark("1.3", status, "; ".join(findings) if findings else "TLS configuration looks strong",
         severity="CRITICAL" if findings else "INFO",
         cvss=7.4 if findings else 0.0)
    ok("Task 1.3 complete")


# ─── 1.4 HTTP Headers ───────────────────────────────────────────────────────────
def task_1_4():
    if already_done("1.4"): ok("1.4 already done"); return
    task_hdr("1.4", "HTTP Security Headers Audit", "HIGH")
    d = task_dir("1.4")
    url = CFG.target_url
    findings = []

    hdr_out, _ = curl(url, extra_args=["-I", "-L"], timeout=30)
    save(hdr_out, f"{d}/headers.txt")

    required_headers = {
        "strict-transport-security": "HSTS missing — MITM risk",
        "content-security-policy": "CSP missing — XSS risk",
        "x-content-type-options": "X-Content-Type-Options missing",
        "x-frame-options": "X-Frame-Options missing — Clickjacking risk",
        "permissions-policy": "Permissions-Policy missing",
        "referrer-policy": "Referrer-Policy missing",
    }
    bad_headers = {
        "x-powered-by": "X-Powered-By exposes technology stack",
        "server": "Server header reveals version info",
        "x-aspnet-version": "ASP.NET version disclosed",
    }

    hdr_lower = hdr_out.lower()
    for h, msg in required_headers.items():
        if h not in hdr_lower:
            findings.append(msg)
            warn(msg)

    for h, msg in bad_headers.items():
        if h in hdr_lower:
            # check if it has version info
            match = re.search(rf'{h}:\s*([^\r\n]+)', hdr_lower)
            if match and match.group(1).strip() not in ("", "-"):
                findings.append(f"{msg}: {match.group(1).strip()}")
                warn(f"{msg}")

    # CORS check
    cors_out, _ = curl(url, extra_args=["-I", "-H", "Origin: https://evil.com"], timeout=15)
    if "access-control-allow-origin: *" in cors_out.lower():
        findings.append("CORS: Access-Control-Allow-Origin: * (wildcard) — any origin allowed")
        warn("CORS wildcard detected!")
    elif "access-control-allow-origin: https://evil.com" in cors_out.lower():
        findings.append("CORS: Reflects arbitrary origins — CORS misconfiguration")
        warn("CORS reflects evil.com!")
    save(cors_out, f"{d}/cors_test.txt")

    # CloudFront vs Origin header comparison
    info("Tip: compare headers via direct ALB IP if you find origin behind CloudFront")
    save("\n".join(findings), f"{d}/header_findings.txt")

    status = "FAIL" if findings else "PASS"
    mark("1.4", status, "; ".join(findings) if findings else "All security headers present",
         severity="HIGH" if findings else "INFO",
         cvss=6.1 if findings else 0.0)
    ok("Task 1.4 complete")


# ─── 1.5 Login Security ─────────────────────────────────────────────────────────
def task_1_5():
    if already_done("1.5"): ok("1.5 already done"); return
    task_hdr("1.5", "Login / Authentication Security", "CRITICAL")
    d = task_dir("1.5")
    url = CFG.target_url
    findings = []

    # Admin panel discovery
    wordlist = "/usr/share/wordlists/dirb/common.txt"
    if check_tool("gobuster") and os.path.exists(wordlist):
        run(["gobuster", "dir", "-u", url, "-w", wordlist,
             "-o", f"{d}/gobuster_dirs.txt", "-q", "--no-error",
             "-x", "php,html,asp,aspx,jsp,json"], timeout=180)
    else:
        warn("gobuster or wordlist missing — trying feroxbuster/dirb")
        if check_tool("dirb"):
            run(["dirb", url, wordlist, "-o", f"{d}/dirb_output.txt", "-S"], timeout=180)

    # ffuf for login endpoints
    if check_tool("ffuf"):
        run(["ffuf", "-u", f"{url}/FUZZ", "-w",
             "/usr/share/wordlists/seclists/Discovery/Web-Content/common.txt",
             "-mc", "200,301,302,401,403", "-o", f"{d}/ffuf_login.json",
             "-of", "json", "-t", "40"], timeout=120)

    # Default credential check (informational)
    login_endpoints = ["/login", "/admin", "/admin/login", "/signin",
                       "/user/login", "/api/login", "/auth/login", "/dashboard"]
    accessible = []
    for ep in login_endpoints:
        out, _ = curl(f"{url}{ep}", extra_args=["-o", "/dev/null", "-w", "%{http_code}"],
                      timeout=10, silent=True)
        code = out.strip().split("\n")[-1]
        if code in ("200", "301", "302", "401"):
            accessible.append(f"{ep} → HTTP {code}")
            ok(f"Found: {ep} → {code}")
    save("\n".join(accessible), f"{d}/login_endpoints.txt")

    # Brute-force check (flag presence of rate limiting)
    info("Testing rate limiting on login endpoint…")
    login_url = f"{url}/login"
    codes = []
    for i in range(5):
        out, _ = curl(login_url, extra_args=["-X", "POST",
                      "-d", "username=admin&password=wrongpass123", "-o", "/dev/null",
                      "-w", "%{http_code}"], timeout=10, silent=True)
        codes.append(out.strip().split("\n")[-1])
    if all(c == "200" for c in codes):
        findings.append("No rate limiting detected on login endpoint — brute-force possible")
        warn("LOGIN: No rate limiting / lockout detected!")
    save(str(codes), f"{d}/rate_limit_test.txt")

    # Account enumeration
    info("Testing account enumeration via login response…")
    r1, _ = curl(login_url, extra_args=["-X", "POST",
                 "-d", "username=admin&password=wrongpassword", "-sI"], timeout=10, silent=True)
    r2, _ = curl(login_url, extra_args=["-X", "POST",
                 "-d", "username=nonexistentuser99999&password=wrongpassword", "-sI"],
                 timeout=10, silent=True)
    if r1 != r2:
        findings.append("Username enumeration possible via different login responses")
        warn("USER ENUM: Different responses for existing vs non-existing users")
    save(f"Valid user response:\n{r1}\n\nInvalid user response:\n{r2}", f"{d}/enum_test.txt")

    # Hydra hint
    save(f"""# Hydra login brute-force examples (run manually if target has login forms)
# HTTP POST form:
hydra -L /usr/share/wordlists/seclists/Usernames/top-usernames-shortlist.txt \\
      -P /usr/share/wordlists/rockyou.txt \\
      {url.replace('https://', '').replace('http://', '')} \\
      http-post-form "/login:username=^USER^&password=^PASS^:Invalid password"

# HTTP Basic Auth:
hydra -l admin -P /usr/share/wordlists/rockyou.txt \\
      -s 443 -S {CFG.target_host} http-get /admin
""", f"{d}/hydra_examples.txt")

    status = "FAIL" if findings else "PASS"
    mark("1.5", status, "; ".join(findings) if findings else "Login security adequate",
         severity="CRITICAL" if findings else "INFO",
         cvss=8.1 if findings else 0.0)
    ok("Task 1.5 complete")


# ─── 1.6 Information Disclosure ─────────────────────────────────────────────────
def task_1_6():
    if already_done("1.6"): ok("1.6 already done"); return
    task_hdr("1.6", "Information Disclosure", "HIGH")
    d = task_dir("1.6")
    url = CFG.target_url
    findings = []

    # Sensitive path discovery
    sensitive_paths = [
        "/.env", "/.env.local", "/.env.production", "/config.json",
        "/web.config", "/phpinfo.php", "/.git/config", "/.git/HEAD",
        "/api/swagger", "/swagger.json", "/openapi.json", "/api/docs",
        "/health", "/status", "/metrics", "/actuator", "/actuator/env",
        "/actuator/beans", "/debug", "/console", "/wp-admin",
        "/server-status", "/server-info", "/.DS_Store", "/robots.txt",
        "/sitemap.xml", "/crossdomain.xml", "/clientaccesspolicy.xml",
        "/backup.zip", "/backup.tar.gz", "/dump.sql", "/.htaccess",
    ]

    exposed = []
    for path in sensitive_paths:
        out, _ = curl(f"{url}{path}", extra_args=["-o", "/dev/null", "-w", "%{http_code}"],
                      timeout=8, silent=True)
        code = out.strip().split("\n")[-1]
        if code in ("200", "301", "302"):
            exposed.append(f"{path} → HTTP {code}")
            ok(f"EXPOSED: {path} → {code}")

            # Get content for evidence
            content, _ = curl(f"{url}{path}", timeout=10, silent=True)
            save(content, f"{d}/exposed_{path.replace('/', '_').lstrip('_')}.txt")

    if exposed:
        save("\n".join(exposed), f"{d}/exposed_paths.txt")
        findings.append(f"Sensitive paths exposed: {exposed}")

    # Error message information disclosure
    info("Testing error message verbosity…")
    err_out, _ = curl(f"{url}/'<>\"", timeout=10, silent=True)
    for pattern in ["stack trace", "exception", "syntax error", "mysql", "postgres",
                    "oracle", "sqlserver", "traceback", "line ", "file "]:
        if pattern in err_out.lower():
            findings.append(f"Verbose error messages expose: {pattern}")
            warn(f"Error disclosure: {pattern}")
            break
    save(err_out, f"{d}/error_disclosure.txt")

    # Google dorking hints
    save(f"""# Google dorking for information disclosure
site:{CFG.target_host} ext:log
site:{CFG.target_host} ext:sql
site:{CFG.target_host} ext:bak
site:{CFG.target_host} "DB_PASSWORD"
site:{CFG.target_host} "api_key" OR "secret_key"
site:{CFG.target_host} filetype:env
site:{CFG.target_host} intitle:"index of"
""", f"{d}/google_dorks.txt")

    # JavaScript file secret scanning
    info("Scanning JavaScript files for secrets…")
    js_out, _ = curl(url, timeout=20, silent=True)
    js_files = re.findall(r'src=["\']([^"\']+\.js[^"\']*)["\']', js_out)
    secrets_found = []
    for js in js_files[:10]:  # limit to 10 files
        js_url = js if js.startswith("http") else f"{url}/{js.lstrip('/')}"
        js_content, _ = curl(js_url, timeout=15, silent=True)
        for pat, label in [
            (r'([A-Za-z0-9]{32,})', "Potential token/secret"),
            (r'api[_-]?key["\s:=]+(["\']?[A-Za-z0-9_\-]{16,})', "API key"),
            (r'password["\s:=]+(["\']?[^\s"\']{6,})', "Password"),
            (r'AKIA[0-9A-Z]{16}', "AWS Access Key"),
        ]:
            hits = re.findall(pat, js_content, re.IGNORECASE)
            if hits and label == "AWS Access Key":
                secrets_found.append(f"AWS Key in {js}: {hits}")
                findings.append(f"AWS Access Key in JS file: {js}")
    if secrets_found:
        save("\n".join(map(str, secrets_found)), f"{d}/js_secrets.txt")

    status = "FAIL" if findings else "PASS"
    mark("1.6", status, "; ".join(findings) if findings else "No significant info disclosure",
         severity="HIGH" if findings else "INFO",
         cvss=5.3 if findings else 0.0)
    ok("Task 1.6 complete")


# ─── 1.7 JWT Security ───────────────────────────────────────────────────────────
def task_1_7():
    if already_done("1.7"): ok("1.7 already done"); return
    task_hdr("1.7", "JWT Token Security", "CRITICAL")
    d = task_dir("1.7")
    url = CFG.target_url
    findings = []

    # Try to capture JWT from login
    info("Attempting JWT capture from login endpoint…")
    login_out, _ = curl(f"{url}/api/login", extra_args=[
        "-X", "POST", "-H", "Content-Type: application/json",
        "-d", '{"username":"admin","password":"admin"}', "-i"
    ], timeout=15, silent=True)

    jwts = extract_jwt(login_out)
    if jwts:
        CFG.jwt = jwts[0]
        CFG.jwt_tokens.extend(jwts)
        ok(f"JWT captured: {CFG.jwt[:60]}…")
        save(CFG.jwt, f"{d}/captured_jwt.txt")
    elif CFG.token:
        CFG.jwt = CFG.token
        info("Using JWT from --token flag")
    else:
        warn("No JWT captured — provide token with --token flag or log in manually")
        save("""# JWT not auto-captured. Manual steps:
# 1. Log in via browser → open DevTools → Application → Cookies or Local Storage
# 2. Copy JWT (starts with eyJ) → re-run with --token <JWT>
# 3. Or capture in Burp Proxy and paste here

# JWT attack checklist (use jwt_tool):
# jwt_tool <TOKEN> -t https://<TARGET>/api/profile -rh "Authorization: Bearer <TOKEN>"
# Test none algorithm: jwt_tool <TOKEN> -X a
# Test RS256→HS256: jwt_tool <TOKEN> -X k -pk public_key.pem
# Brute force secret: jwt_tool <TOKEN> -C -d /usr/share/wordlists/rockyou.txt
""", f"{d}/jwt_manual_instructions.txt")
        mark("1.7", "PARTIAL", "JWT not captured — manual testing required", "HIGH")
        return

    jwt = CFG.jwt
    # Run jwt_tool if available
    if check_tool("jwt_tool"):
        # Test none algorithm
        run(["jwt_tool", jwt, "-X", "a"], outfile=f"{d}/jwt_none_alg.txt", timeout=30)
        # Decode and analyse
        run(["jwt_tool", jwt], outfile=f"{d}/jwt_decode.txt", timeout=20)
        # Brute force (quick wordlist)
        wl = "/usr/share/wordlists/rockyou.txt"
        if os.path.exists(wl):
            run(["jwt_tool", jwt, "-C", "-d", wl], outfile=f"{d}/jwt_bruteforce.txt", timeout=120)

        none_out = open(f"{d}/jwt_none_alg.txt").read() if os.path.exists(f"{d}/jwt_none_alg.txt") else ""
        bf_out = open(f"{d}/jwt_bruteforce.txt").read() if os.path.exists(f"{d}/jwt_bruteforce.txt") else ""

        if "EXPLOIT" in none_out or "none" in none_out.lower():
            findings.append("JWT none algorithm accepted — authentication bypass possible")
        if "secret" in bf_out.lower() and "found" in bf_out.lower():
            findings.append("JWT secret cracked via brute-force")
    else:
        warn("jwt_tool not installed — manual JWT testing required")
        findings.append("jwt_tool missing — automated JWT tests skipped")

    # Manual Burp guide
    save(f"""# JWT Manual Testing in Burp Suite
# Token: {jwt[:80]}...
#
# 1. none algorithm:
#    Header: {{"alg":"none","typ":"JWT"}}  → base64url encode → JWT with empty sig
#    Send to /api/profile with modified token
#
# 2. RS256 → HS256 confusion:
#    Grab public key from /api/jwks or /.well-known/jwks.json
#    Sign token with HS256 using public key as HMAC secret
#    jwt_tool {jwt[:30]}... -X k -pk server_public.pem
#
# 3. Expiry bypass:
#    Decode JWT → modify "exp" claim to far future → re-sign (if secret known)
#
# 4. Privilege escalation:
#    Change "role": "user" to "role": "admin" in payload
#    Change "user_id": 1 to higher value (IDOR via JWT)
""", f"{d}/jwt_burp_guide.txt")

    status = "FAIL" if findings else "PASS"
    mark("1.7", status, "; ".join(findings) if findings else "JWT handling appears secure",
         severity="CRITICAL" if findings else "INFO",
         cvss=9.8 if "bypass" in " ".join(findings) else 7.5)
    ok("Task 1.7 complete")


# ─── 1.8 Session Management ─────────────────────────────────────────────────────
def task_1_8():
    if already_done("1.8"): ok("1.8 already done"); return
    task_hdr("1.8", "Session Management Security", "HIGH")
    d = task_dir("1.8")
    url = CFG.target_url
    findings = []

    # Get session cookie and inspect its attributes
    info("Checking session cookie attributes…")
    resp, _ = curl(url, extra_args=["-c", f"{d}/cookies.txt", "-i"], timeout=20, silent=True)
    save(resp, f"{d}/session_response.txt")

    cookies = open(f"{d}/cookies.txt").read() if os.path.exists(f"{d}/cookies.txt") else ""

    # Check Set-Cookie headers
    set_cookies = re.findall(r'(?i)set-cookie:\s*([^\r\n]+)', resp)
    for cookie_line in set_cookies:
        cl = cookie_line.lower()
        issues = []
        if "httponly" not in cl:
            issues.append("HttpOnly flag missing → XSS can steal cookie")
        if "secure" not in cl:
            issues.append("Secure flag missing → cookie sent over HTTP")
        if "samesite" not in cl:
            issues.append("SameSite not set → CSRF risk")
        if issues:
            findings.extend(issues)
            warn(f"Cookie issue: {cookie_line[:60]}… → {issues}")
    save("\n".join(set_cookies), f"{d}/set_cookie_headers.txt")

    # Session fixation test
    info("Testing session fixation…")
    pre_login, _ = curl(f"{url}/login", extra_args=["-c", f"{d}/pre_login.txt", "-i"],
                         timeout=10, silent=True)
    pre_session = re.search(r'session[^=]*=([^;\s]+)', pre_login, re.IGNORECASE)
    # Post-login: simulate
    post_login, _ = curl(f"{url}/login", extra_args=[
        "-X", "POST", "-d", "username=admin&password=admin",
        "-b", f"{d}/pre_login.txt", "-c", f"{d}/post_login.txt", "-i"
    ], timeout=10, silent=True)
    post_session = re.search(r'session[^=]*=([^;\s]+)', post_login, re.IGNORECASE)
    if pre_session and post_session and pre_session.group(1) == post_session.group(1):
        findings.append("Session fixation: session ID not rotated after login")
        warn("SESSION FIXATION: same session ID before and after login!")
    save(f"Pre: {pre_session}\nPost: {post_session}" if pre_session else "Could not detect session",
         f"{d}/session_fixation.txt")

    # Session invalidation on logout
    info("Testing session invalidation on logout…")
    save("""# Manual Burp test for session invalidation:
# 1. Log in → capture session token in Burp
# 2. Log out via the application
# 3. Replay the original session token in a new request
# 4. If server still responds 200 with user data → session NOT invalidated → FINDING
""", f"{d}/session_logout_manual.txt")

    status = "FAIL" if findings else "PASS"
    mark("1.8", status, "; ".join(findings) if findings else "Session management adequate",
         severity="HIGH" if findings else "INFO",
         cvss=7.5 if findings else 0.0)
    ok("Task 1.8 complete")


# ─── Exports ────────────────────────────────────────────────────────────────────
RECON_TASKS = {
    "1.1": task_1_1,
    "1.2": task_1_2,
    "1.3": task_1_3,
    "1.4": task_1_4,
    "1.5": task_1_5,
    "1.6": task_1_6,
    "1.7": task_1_7,
    "1.8": task_1_8,
}
