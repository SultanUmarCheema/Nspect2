"""
nspect v2.5 — modes/cloud_defense.py
Multi-cloud security audit: AWS (full), GCP (basic), Azure (basic).
Runs cloud-specific security checks and maps to CIS Cloud Benchmarks.
"""

import shutil
from core.config import CFG, mark
from core.utils  import info, ok, warn, err, banner, auth_gate, run, save


# ────────────────────────────────────────────────────────────────────────────
# AWS Audit (full — same as v2.0 cloud.py, enhanced)
# ────────────────────────────────────────────────────────────────────────────
def _aws_audit():
    import os
    profile = f"--profile {CFG.aws_profile}" if CFG.aws_profile else ""
    region  = f"--region {CFG.aws_region}"
    base    = f"aws {profile} {region}"
    d       = os.path.join(CFG.out_dir, "cloud_aws")
    os.makedirs(d, exist_ok=True)

    findings = []

    # 1. Identity
    info("AWS: Caller identity …")
    out = run(f"{base} sts get-caller-identity 2>&1", shell=True, silent=True) or ""
    save(out, f"{d}/identity.json")
    if "UserId" in out:
        ok(f"  Identity confirmed")

    # 2. S3 Buckets
    info("AWS: S3 bucket enumeration …")
    buckets_raw = run(f"{base} s3api list-buckets --query 'Buckets[].Name' --output text 2>&1",
                      shell=True, silent=True) or ""
    buckets = [b.strip() for b in buckets_raw.split() if b.strip()]
    CFG.s3_buckets = buckets
    info(f"  Found {len(buckets)} buckets")

    for bucket in buckets:
        # Public ACL check
        acl = run(f"{base} s3api get-bucket-acl --bucket {bucket} --output json 2>&1",
                  shell=True, silent=True) or ""
        if "AllUsers" in acl or "AuthenticatedUsers" in acl:
            findings.append(f"S3 bucket {bucket} has public ACL")
            err(f"  PUBLIC ACL: {bucket}")

        # Block Public Access
        bpa = run(f"{base} s3api get-public-access-block --bucket {bucket} 2>&1",
                  shell=True, silent=True) or ""
        if '"BlockPublicAcls": false' in bpa or '"BlockPublicPolicy": false' in bpa:
            findings.append(f"S3 {bucket}: Block Public Access not fully enabled")
            warn(f"  BPA not fully enabled: {bucket}")

        # Encryption
        enc = run(f"{base} s3api get-bucket-encryption --bucket {bucket} 2>&1",
                  shell=True, silent=True) or ""
        if "ServerSideEncryptionRule" not in enc:
            findings.append(f"S3 {bucket}: no default encryption")
            warn(f"  No encryption: {bucket}")

        save(acl + "\n" + bpa + "\n" + enc, f"{d}/s3_{bucket}.txt")

    # 3. IAM
    info("AWS: IAM audit …")
    users = run(f"{base} iam list-users --query 'Users[*].[UserName,CreateDate]' "
                f"--output text 2>&1", shell=True, silent=True) or ""
    save(users, f"{d}/iam_users.txt")

    # MFA check
    mfa_raw = run(f"{base} iam list-virtual-mfa-devices "
                  f"--assignment-status Unassigned --output text 2>&1",
                  shell=True, silent=True) or ""
    if mfa_raw.strip() and "None" not in mfa_raw:
        findings.append(f"IAM users without MFA detected")
        warn("  Some IAM users have no MFA assigned")

    # Access key age
    for username in [line.split()[0] for line in users.splitlines() if line.strip()]:
        keys = run(f"{base} iam list-access-keys --user-name {username} "
                   f"--query 'AccessKeyMetadata[*].[AccessKeyId,Status,CreateDate]' "
                   f"--output text 2>&1", shell=True, silent=True) or ""
        for kline in keys.splitlines():
            parts = kline.split()
            if len(parts) >= 3 and "Active" in parts[1]:
                info(f"  Active key for {username}: {parts[0]} created {parts[2]}")

    # Dangerous policies
    dangerous = [
        "AdministratorAccess", "PowerUserAccess",
        "IAMFullAccess", "AmazonEC2FullAccess",
    ]
    for pol in dangerous:
        attached = run(
            f"{base} iam list-entities-for-policy "
            f"--policy-arn arn:aws:iam::aws:policy/{pol} "
            f"--query '[PolicyUsers,PolicyGroups,PolicyRoles]' "
            f"--output text 2>&1",
            shell=True, silent=True
        ) or ""
        if attached.strip() and attached.strip() != "None\tNone\tNone":
            findings.append(f"Dangerous IAM policy attached: {pol}")
            warn(f"  {pol} is attached to principals")
        save(attached, f"{d}/iam_policy_{pol}.txt")

    # 4. EC2 — IMDSv2 + Security Groups
    info("AWS: EC2 audit …")
    instances = run(
        f"{base} ec2 describe-instances "
        f"--query 'Reservations[*].Instances[*].[InstanceId,State.Name,"
        f"MetadataOptions.HttpTokens,PublicIpAddress]' --output text 2>&1",
        shell=True, silent=True
    ) or ""
    save(instances, f"{d}/ec2_instances.txt")
    if "optional" in instances.lower():
        findings.append("EC2 instance(s) using IMDSv1 (HttpTokens=optional)")
        err("  IMDSv1 detected — upgrade to IMDSv2 immediately!")

    # Wide-open security groups
    sgs = run(
        f"{base} ec2 describe-security-groups "
        f"--query \"SecurityGroups[?IpPermissions[?IpRanges[?CidrIp=='0.0.0.0/0']]]"
        f".[GroupId,GroupName]\" --output text 2>&1",
        shell=True, silent=True
    ) or ""
    save(sgs, f"{d}/ec2_open_sgs.txt")
    if sgs.strip():
        for sg in sgs.splitlines():
            if sg.strip():
                findings.append(f"Security group open to 0.0.0.0/0: {sg.strip()}")
                err(f"  Open SG: {sg.strip()}")

    # 5. RDS
    info("AWS: RDS audit …")
    rds = run(
        f"{base} rds describe-db-instances "
        f"--query 'DBInstances[*].[DBInstanceIdentifier,PubliclyAccessible,"
        f"StorageEncrypted]' --output text 2>&1",
        shell=True, silent=True
    ) or ""
    save(rds, f"{d}/rds_instances.txt")
    for line in rds.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].lower() == "true":
            findings.append(f"RDS publicly accessible: {parts[0]}")
            err(f"  PUBLIC RDS: {parts[0]}")
        if len(parts) >= 3 and parts[2].lower() == "false":
            findings.append(f"RDS not encrypted: {parts[0]}")
            warn(f"  Unencrypted RDS: {parts[0]}")

    # 6. CloudTrail
    info("AWS: CloudTrail audit …")
    trails = run(
        f"{base} cloudtrail describe-trails --include-shadow-trails false "
        f"--output json 2>&1", shell=True, silent=True) or ""
    save(trails, f"{d}/cloudtrail.json")
    if '"IsMultiRegionTrail": false' in trails:
        findings.append("CloudTrail is not multi-region")
        warn("  CloudTrail is single-region only")
    if '"LogFileValidationEnabled": false' in trails:
        findings.append("CloudTrail log file validation disabled")
        warn("  CloudTrail log validation OFF")

    # 7. GuardDuty
    info("AWS: GuardDuty status …")
    gd = run(f"{base} guardduty list-detectors --output text 2>&1",
             shell=True, silent=True) or ""
    if not gd.strip() or "NONE" in gd.upper():
        findings.append("GuardDuty not enabled")
        err("  GuardDuty is NOT enabled!")

    # 8. Secrets Manager — list only (no values)
    info("AWS: Secrets Manager listing …")
    secrets = run(f"{base} secretsmanager list-secrets "
                  f"--query 'SecretList[*].Name' --output text 2>&1",
                  shell=True, silent=True) or ""
    save(secrets, f"{d}/secrets_list.txt")
    info(f"  {len(secrets.split())} secrets listed (names only)")

    # 9. Lambda env vars (first 5 functions)
    info("AWS: Lambda audit …")
    funcs = run(
        f"{base} lambda list-functions "
        f"--query 'Functions[:5].FunctionName' --output text 2>&1",
        shell=True, silent=True
    ) or ""
    for fn in funcs.split():
        env_raw = run(
            f"{base} lambda get-function-configuration --function-name {fn} "
            f"--query 'Environment.Variables' --output json 2>&1",
            shell=True, silent=True
        ) or ""
        save(env_raw, f"{d}/lambda_{fn}_env.json")
        key_signs = ["password", "secret", "key", "token", "api_key"]
        if any(k in env_raw.lower() for k in key_signs):
            findings.append(f"Lambda {fn} may have secrets in env vars")
            warn(f"  Lambda env may contain secrets: {fn}")

    # 10. WAF association
    info("AWS: WAF check …")
    waf_regional = run(
        f"{base} wafv2 list-web-acls --scope REGIONAL "
        f"--query 'WebACLs[*].Name' --output text 2>&1",
        shell=True, silent=True
    ) or ""
    if not waf_regional.strip():
        findings.append("No AWS WAF WebACLs found in region")
        warn("  No regional WAF WebACLs configured")
    else:
        ok(f"  WAF WebACLs: {waf_regional.strip()}")

    # Mark results
    save("\n".join(findings), f"{d}/aws_findings.txt")
    if findings:
        crit = [f for f in findings if "IMDSv1" in f or "PUBLIC" in f.upper() or "GuardDuty" in f]
        sev = "CRITICAL" if crit else "HIGH"
        mark("cloud.aws", "FAIL", f"{len(findings)} AWS findings", sev,
             9.0 if sev == "CRITICAL" else 7.5, "\n".join(findings[:10]))
    else:
        mark("cloud.aws", "PASS", "No critical AWS misconfigurations found", "INFO", 0.0)

    return findings


# ────────────────────────────────────────────────────────────────────────────
# GCP Audit (basic)
# ────────────────────────────────────────────────────────────────────────────
def _gcp_audit():
    if not shutil.which("gcloud"):
        warn("gcloud CLI not found — skipping GCP audit")
        mark("cloud.gcp", "SKIP", "gcloud not installed", "INFO", 0.0)
        return []

    import os
    d = os.path.join(CFG.out_dir, "cloud_gcp")
    os.makedirs(d, exist_ok=True)
    project = f"--project {CFG.gcp_project}" if CFG.gcp_project else ""
    findings = []

    info("GCP: IAM audit …")
    iam = run(f"gcloud projects get-iam-policy {CFG.gcp_project} "
              f"--format=json 2>&1", shell=True, silent=True) or ""
    save(iam, f"{d}/iam_policy.json")
    if "roles/owner" in iam and "allUsers" in iam:
        findings.append("GCP project has allUsers with roles/owner")
        err("  CRITICAL: GCP project world-readable with owner role!")

    info("GCP: Storage buckets …")
    buckets = run("gsutil ls 2>&1", shell=True, silent=True) or ""
    save(buckets, f"{d}/buckets.txt")
    for bucket in buckets.splitlines():
        b = bucket.strip().rstrip("/")
        if not b:
            continue
        iam_out = run(f"gsutil iam get {b} 2>&1", shell=True, silent=True) or ""
        if "allUsers" in iam_out:
            findings.append(f"GCP bucket {b} publicly accessible")
            err(f"  PUBLIC GCP BUCKET: {b}")

    if findings:
        mark("cloud.gcp", "FAIL", "; ".join(findings), "HIGH", 8.0)
    else:
        mark("cloud.gcp", "PASS", "No critical GCP issues found", "INFO", 0.0)

    return findings


# ────────────────────────────────────────────────────────────────────────────
# Azure Audit (basic)
# ────────────────────────────────────────────────────────────────────────────
def _azure_audit():
    if not shutil.which("az"):
        warn("az CLI not found — skipping Azure audit")
        mark("cloud.azure", "SKIP", "az CLI not installed", "INFO", 0.0)
        return []

    import os
    d = os.path.join(CFG.out_dir, "cloud_azure")
    os.makedirs(d, exist_ok=True)
    sub = f"--subscription {CFG.azure_subscription}" if CFG.azure_subscription else ""
    findings = []

    info("Azure: Subscription info …")
    account = run("az account show --output json 2>&1", shell=True, silent=True) or ""
    save(account, f"{d}/account.json")

    info("Azure: Storage accounts …")
    storage = run(f"az storage account list {sub} "
                  f"--query '[*].[name,primaryEndpoints.blob,allowBlobPublicAccess]' "
                  f"--output tsv 2>&1", shell=True, silent=True) or ""
    save(storage, f"{d}/storage.txt")
    for line in storage.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2].lower() == "true":
            findings.append(f"Azure storage {parts[0]} allows public blob access")
            warn(f"  PUBLIC blob: {parts[0]}")

    info("Azure: Security Center status …")
    sec = run(f"az security assessment list {sub} "
              f"--query '[?properties.status.code==`Unhealthy`].displayName' "
              f"--output tsv 2>&1", shell=True, silent=True) or ""
    if sec.strip():
        for item in sec.strip().splitlines()[:5]:
            findings.append(f"Azure Security Center: {item.strip()}")
            warn(f"  Unhealthy: {item.strip()}")

    if findings:
        mark("cloud.azure", "FAIL", "; ".join(findings), "HIGH", 7.5)
    else:
        mark("cloud.azure", "PASS", "No critical Azure issues found", "INFO", 0.0)

    return findings


# ────────────────────────────────────────────────────────────────────────────
# Entry Point
# ────────────────────────────────────────────────────────────────────────────
def run_cloud_defense():
    """Multi-cloud security audit: AWS + optional GCP/Azure."""
    from report.generator import generate_html_report

    banner()
    auth_gate()

    info("=== CLOUD DEFENSE MODE ===")
    info(f"Cloud Provider: {CFG.cloud_provider.upper()}")
    info(f"Target: {CFG.target_url}\n")

    all_findings = []

    # Always run AWS by default (or if explicitly selected)
    if CFG.cloud_provider in ("aws", "all"):
        info("─── AWS Audit ───")
        all_findings += _aws_audit()

    if CFG.cloud_provider in ("gcp", "all"):
        info("─── GCP Audit ───")
        all_findings += _gcp_audit()

    if CFG.cloud_provider in ("azure", "all"):
        info("─── Azure Audit ───")
        all_findings += _azure_audit()

    # Summary
    from core.utils import G, R, Y, BLD, RST
    print(f"\n{BLD}Cloud Defense Summary{RST}")
    print(f"  Total findings: {len(all_findings)}")
    print(f"  Critical: {R}{CFG.critical_count}{RST}  "
          f"High: {Y}{CFG.high_count}{RST}  "
          f"Medium: {CFG.medium_count}\n")

    report_path = generate_html_report()
    ok(f"Cloud defense report: {report_path}")
    return report_path
