"""
nspect - modes/cloud.py
Cloud Audit Mode — Full AWS Security Assessment
Covers: S3, IAM, EC2, RDS, CloudTrail, GuardDuty, Secrets Manager, Lambda, VPC
"""

import os
import re
import json
from core.utils import (info, ok, warn, err, run, curl, save, check_tool, task_hdr, ts)
from core.config import CFG, mark, task_dir


def run_cloud_audit():
    task_hdr("CLOUD", "AWS Cloud Security Full Audit", "CRITICAL")
    d = task_dir("cloud_audit")
    t = CFG.target_host.split(".")[0]
    findings = []

    aws = ["aws", "--region", CFG.aws_region, "--output", "json"]
    if CFG.aws_profile:
        aws += ["--profile", CFG.aws_profile]

    # ── Identity ─────────────────────────────────────────────────────────────────
    info("[AWS] Confirming identity…")
    id_out, _ = run(aws + ["sts", "get-caller-identity"], outfile=f"{d}/identity.json", timeout=15)
    ok(f"Identity: {id_out[:300]}")

    # ── S3 Audit ─────────────────────────────────────────────────────────────────
    info("[S3] Listing all buckets…")
    buckets_out, _ = run(aws + ["s3api", "list-buckets"], outfile=f"{d}/s3_buckets.json", timeout=20)
    bucket_names = re.findall(r'"Name":\s*"([^"]+)"', buckets_out)
    ok(f"Buckets found: {len(bucket_names)}")

    for bucket in bucket_names:
        bd = f"{d}/s3_{bucket}"
        os.makedirs(bd, exist_ok=True)

        # Public access block
        bpa, _ = run(aws + ["s3api", "get-public-access-block", "--bucket", bucket],
                      outfile=f"{bd}/public_access_block.json", timeout=10, silent=True)
        if "false" in bpa.lower():
            findings.append(f"S3 CRITICAL: {bucket} has Block Public Access disabled")
            warn(f"S3 PUBLIC BLOCK DISABLED: {bucket}")

        # Encryption
        enc, _ = run(aws + ["s3api", "get-bucket-encryption", "--bucket", bucket],
                      outfile=f"{bd}/encryption.json", timeout=10, silent=True)
        if "ServerSideEncryptionConfiguration" not in enc:
            findings.append(f"S3: {bucket} default encryption not configured")

        # Versioning
        ver, _ = run(aws + ["s3api", "get-bucket-versioning", "--bucket", bucket],
                      outfile=f"{bd}/versioning.json", timeout=10, silent=True)
        if "Enabled" not in ver:
            findings.append(f"S3: {bucket} versioning disabled")

        # Logging
        log, _ = run(aws + ["s3api", "get-bucket-logging", "--bucket", bucket],
                      outfile=f"{bd}/logging.json", timeout=10, silent=True)
        if "LoggingEnabled" not in log:
            findings.append(f"S3: {bucket} access logging disabled")

        # Replication / lifecycle
        run(aws + ["s3api", "get-bucket-lifecycle-configuration", "--bucket", bucket],
            outfile=f"{bd}/lifecycle.json", timeout=10, silent=True)

    # ── IAM Audit ────────────────────────────────────────────────────────────────
    info("[IAM] Auditing users, roles, policies…")
    run(aws + ["iam", "list-users"], outfile=f"{d}/iam_users.json", timeout=20)
    run(aws + ["iam", "list-roles"], outfile=f"{d}/iam_roles.json", timeout=20)
    run(aws + ["iam", "get-account-password-policy"], outfile=f"{d}/iam_pwd_policy.json", timeout=10)
    run(aws + ["iam", "generate-credential-report"], timeout=15, silent=True)
    run(aws + ["iam", "get-credential-report"], outfile=f"{d}/iam_credential_report.json", timeout=15)

    # Check for users without MFA
    users_out = open(f"{d}/iam_users.json").read() if os.path.exists(f"{d}/iam_users.json") else ""
    user_names = re.findall(r'"UserName":\s*"([^"]+)"', users_out)
    for user in user_names[:20]:  # limit to 20
        mfa_out, _ = run(aws + ["iam", "list-mfa-devices", "--user-name", user],
                          timeout=10, silent=True)
        if '"MFADevices": []' in mfa_out or not re.search(r'"SerialNumber"', mfa_out):
            findings.append(f"IAM user without MFA: {user}")
            warn(f"NO MFA: {user}")

    # Check for old access keys
    for user in user_names[:20]:
        keys_out, _ = run(aws + ["iam", "list-access-keys", "--user-name", user],
                           timeout=10, silent=True)
        keys = re.findall(r'"AccessKeyId":\s*"([^"]+)"', keys_out)
        statuses = re.findall(r'"Status":\s*"([^"]+)"', keys_out)
        for key, status in zip(keys, statuses):
            if status == "Active":
                ok(f"  Active key for {user}: {key[:10]}…")

    # Admin policy check
    pols_out, _ = run(aws + ["iam", "list-policies", "--scope", "Local"],
                       outfile=f"{d}/local_policies.json", timeout=20)

    # ── EC2 Audit ────────────────────────────────────────────────────────────────
    info("[EC2] Auditing instances…")
    ec2_out, _ = run(aws + ["ec2", "describe-instances",
                              "--query", "Reservations[*].Instances[*].{ID:InstanceId,State:State.Name,Type:InstanceType,IP:PublicIpAddress,IMDS:MetadataOptions,Tags:Tags}"],
                      outfile=f"{d}/ec2_instances.json", timeout=20)

    if "optional" in ec2_out.lower():
        findings.append("EC2: IMDSv2 not enforced (http-tokens: optional) → SSRF risk!")
        warn("IMDSV1 ACTIVE!")

    # Security groups — look for 0.0.0.0/0 on sensitive ports
    sg_out, _ = run(aws + ["ec2", "describe-security-groups"],
                     outfile=f"{d}/security_groups.json", timeout=20)
    for port, svc in [("22", "SSH"), ("3306", "MySQL"), ("5432", "PostgreSQL"),
                       ("27017", "MongoDB"), ("6379", "Redis"), ("9200", "Elasticsearch")]:
        if f'"FromPort": {port}' in sg_out and '"CidrIp": "0.0.0.0/0"' in sg_out:
            findings.append(f"Security Group: port {port} ({svc}) open to 0.0.0.0/0!")
            warn(f"SG OPEN TO WORLD: {port}/{svc}")

    # EBS encryption
    ebs_out, _ = run(aws + ["ec2", "describe-volumes",
                              "--query", "Volumes[*].{ID:VolumeId,Encrypted:Encrypted}"],
                      outfile=f"{d}/ebs_volumes.json", timeout=20)
    if "false" in ebs_out.lower():
        findings.append("EC2: Unencrypted EBS volumes detected")
        warn("UNENCRYPTED EBS!")

    # ── RDS Audit ────────────────────────────────────────────────────────────────
    info("[RDS] Auditing database instances…")
    rds_out, _ = run(aws + ["rds", "describe-db-instances",
                              "--query", "DBInstances[*].{ID:DBInstanceIdentifier,Public:PubliclyAccessible,Encrypted:StorageEncrypted,Multi:MultiAZ,Backup:BackupRetentionPeriod,Engine:Engine,Version:EngineVersion,DeletionProtection:DeletionProtection}"],
                      outfile=f"{d}/rds_instances.json", timeout=20)
    if '"PubliclyAccessible": true' in rds_out:
        findings.append("RDS: Instance publicly accessible from internet!")
        warn("RDS PUBLIC!")
    if '"StorageEncrypted": false' in rds_out:
        findings.append("RDS: Unencrypted database storage")
    if '"DeletionProtection": false' in rds_out:
        findings.append("RDS: Deletion protection disabled")

    # RDS public snapshots
    run(aws + ["rds", "describe-db-snapshots", "--include-public", "--snapshot-type", "public"],
        outfile=f"{d}/rds_public_snapshots.json", timeout=20)

    # ── CloudTrail ───────────────────────────────────────────────────────────────
    info("[CloudTrail] Checking logging…")
    ct_out, _ = run(aws + ["cloudtrail", "describe-trails", "--include-shadow-trails", "false"],
                     outfile=f"{d}/cloudtrail.json", timeout=15)
    if '"IsLogging": false' in ct_out or not ct_out.strip() or ct_out.strip() == "{}":
        findings.append("CloudTrail: Not enabled or not logging!")
        warn("CLOUDTRAIL DISABLED!")
    if '"IsMultiRegionTrail": false' in ct_out:
        findings.append("CloudTrail: Not multi-region — blind spots exist")
    if '"LogFileValidationEnabled": false' in ct_out:
        findings.append("CloudTrail: Log file validation disabled!")
        warn("LOG VALIDATION OFF!")

    # ── GuardDuty ────────────────────────────────────────────────────────────────
    info("[GuardDuty] Checking threat detection…")
    gd_out, _ = run(aws + ["guardduty", "list-detectors"], outfile=f"{d}/guardduty.json", timeout=15)
    if '"DetectorIds": []' in gd_out or not re.search(r'"[a-f0-9]{32}"', gd_out):
        findings.append("GuardDuty: Not enabled — zero automated threat detection!")
        warn("GUARDDUTY DISABLED!")
    else:
        detector_id = re.search(r'"([a-f0-9]{32})"', gd_out)
        if detector_id:
            # Get recent findings
            run(aws + ["guardduty", "list-findings", "--detector-id", detector_id.group(1),
                        "--finding-criteria", '{"Criterion":{"severity":{"Gte":5}}}'],
                outfile=f"{d}/guardduty_findings.json", timeout=15)

    # ── Secrets Manager ──────────────────────────────────────────────────────────
    info("[Secrets Manager] Listing secrets…")
    sm_out, _ = run(aws + ["secretsmanager", "list-secrets"],
                     outfile=f"{d}/secrets_list.json", timeout=15)
    secret_names = re.findall(r'"Name":\s*"([^"]+)"', sm_out)
    ok(f"Secrets found: {len(secret_names)}")
    save("\n".join(secret_names), f"{d}/secret_names.txt")

    # ── Lambda ───────────────────────────────────────────────────────────────────
    info("[Lambda] Checking functions…")
    lm_out, _ = run(aws + ["lambda", "list-functions",
                             "--query", "Functions[*].{Name:FunctionName,Role:Role,Runtime:Runtime,Timeout:Timeout}"],
                     outfile=f"{d}/lambda_functions.json", timeout=20)

    # ── VPC ──────────────────────────────────────────────────────────────────────
    info("[VPC] Checking flow logs and NACLs…")
    run(aws + ["ec2", "describe-flow-logs"], outfile=f"{d}/vpc_flow_logs.json", timeout=15)
    run(aws + ["ec2", "describe-network-acls"], outfile=f"{d}/nacls.json", timeout=15)

    # ── WAF ──────────────────────────────────────────────────────────────────────
    info("[WAF] Checking Web ACLs…")
    run(["aws", "wafv2", "list-web-acls", "--scope", "REGIONAL",
          "--region", CFG.aws_region, "--output", "json"],
        outfile=f"{d}/waf_acls.json", timeout=15)

    # ── Summary ──────────────────────────────────────────────────────────────────
    print(f"\n{'─'*60}")
    ok(f"Cloud audit complete — {len(findings)} findings")
    for i, f in enumerate(findings, 1):
        print(f"  {i}. {f}")
    save("\n".join(findings), f"{d}/cloud_audit_summary.txt")
    mark("cloud", "FAIL" if findings else "PASS",
         "; ".join(findings[:5]),
         severity="CRITICAL" if any("PUBLIC" in f.upper() or "DISABLED" in f.upper()
                                     for f in findings) else "HIGH")
