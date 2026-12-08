"""S3 checks: Block Public Access, HTTPS-only policy, versioning."""
import json

from botocore.exceptions import ClientError

from ..models import Finding

BPA_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def run(session):
    s3 = session.client("s3")
    account_bpa = _account_block_public_access(session)
    findings = []
    for bucket in s3.list_buckets()["Buckets"]:
        name = bucket["Name"]
        findings.append(check_block_public_access(s3, name, account_bpa))
        findings.append(check_https_only(s3, name))
        findings.append(check_versioning(s3, name))
    return findings


def _account_block_public_access(session):
    """Account-wide BPA overrides bucket settings, so a bucket can pass through it."""
    account_id = session.client("sts").get_caller_identity()["Account"]
    try:
        cfg = session.client("s3control").get_public_access_block(AccountId=account_id)
        return all(cfg["PublicAccessBlockConfiguration"].get(k) for k in BPA_KEYS)
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            return False
        raise


def check_block_public_access(s3, name, account_bpa):
    """CIS 2.1.4"""
    if account_bpa:
        return Finding("CIS-2.1.4", f"s3://{name}", "PASS", "Covered by account-level Block Public Access")
    try:
        cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            return Finding("CIS-2.1.4", f"s3://{name}", "FAIL", "No Block Public Access configuration")
        raise
    off = [k for k in BPA_KEYS if not cfg.get(k)]
    if off:
        return Finding("CIS-2.1.4", f"s3://{name}", "FAIL", f"Disabled: {', '.join(off)}")
    return Finding("CIS-2.1.4", f"s3://{name}", "PASS", "All four settings enabled")


def denies_insecure_transport(policy):
    """True if a Deny statement fires when aws:SecureTransport is false."""
    statements = policy.get("Statement", [])
    statements = statements if isinstance(statements, list) else [statements]
    for st in statements:
        if st.get("Effect") != "Deny":
            continue
        cond = st.get("Condition", {}).get("Bool", {})
        if str(cond.get("aws:SecureTransport", "")).lower() == "false":
            return True
    return False


def check_https_only(s3, name):
    """CIS 2.1.1"""
    try:
        policy = json.loads(s3.get_bucket_policy(Bucket=name)["Policy"])
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchBucketPolicy":
            return Finding("CIS-2.1.1", f"s3://{name}", "FAIL", "No bucket policy")
        raise
    ok = denies_insecure_transport(policy)
    return Finding("CIS-2.1.1", f"s3://{name}", "PASS" if ok else "FAIL",
                   "Denies non-HTTPS requests" if ok else "Policy does not deny non-HTTPS requests")


def check_versioning(s3, name):
    """Lab baseline"""
    status = s3.get_bucket_versioning(Bucket=name).get("Status", "Disabled")
    return Finding("LAB-S3-VER", f"s3://{name}", "PASS" if status == "Enabled" else "FAIL",
                   f"Versioning: {status}")
