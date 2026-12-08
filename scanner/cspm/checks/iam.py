"""IAM checks: root account hygiene, MFA, and wildcard admin policies."""
import json
from urllib.parse import unquote

from botocore.exceptions import ClientError

from ..models import Finding


def run(session):
    iam = session.client("iam")
    findings = []
    findings += check_root(iam)
    findings += check_console_users_mfa(iam)
    findings += check_full_admin_policies(iam)
    return findings


def check_root(iam):
    """CIS 1.4 and 1.5 come from one cheap call: GetAccountSummary."""
    summary = iam.get_account_summary()["SummaryMap"]
    keys = summary.get("AccountAccessKeysPresent", 0)
    mfa = summary.get("AccountMFAEnabled", 0)
    return [
        Finding("CIS-1.4", "root user", "PASS" if keys == 0 else "FAIL",
                f"Root access keys present: {keys}"),
        Finding("CIS-1.5", "root user", "PASS" if mfa == 1 else "FAIL",
                f"Root MFA enabled: {bool(mfa)}"),
    ]


def check_console_users_mfa(iam):
    """CIS 1.10: a user with a console password must have an MFA device."""
    findings = []
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            name = user["UserName"]
            try:
                iam.get_login_profile(UserName=name)
            except ClientError as err:
                if err.response["Error"]["Code"] == "NoSuchEntity":
                    continue  # no console password = programmatic-only user
                raise
            devices = iam.list_mfa_devices(UserName=name)["MFADevices"]
            findings.append(Finding(
                "CIS-1.10", f"iam-user/{name}",
                "PASS" if devices else "FAIL",
                f"Console access with {len(devices)} MFA device(s)"))
    return findings


def _statements(document):
    """IAM may return a policy as a URL-encoded string or as a dict."""
    if isinstance(document, str):
        document = json.loads(unquote(document))
    statements = document.get("Statement", [])
    return statements if isinstance(statements, list) else [statements]


def grants_full_admin(document):
    """True if any Allow statement has Action '*' on Resource '*'."""
    for st in _statements(document):
        if st.get("Effect") != "Allow":
            continue
        actions = st.get("Action", [])
        resources = st.get("Resource", [])
        actions = [actions] if isinstance(actions, str) else actions
        resources = [resources] if isinstance(resources, str) else resources
        if "*" in actions and "*" in resources:
            return True
    return False


def check_full_admin_policies(iam):
    """
    CIS 1.16 targets policies WE wrote: customer-managed policies that are
    attached, plus inline policies on roles and users. AWS-managed policies
    such as AdministratorAccess are out of scope for this control.
    """
    findings = []

    # Customer-managed policies that are attached to something
    for page in iam.get_paginator("list_policies").paginate(Scope="Local", OnlyAttached=True):
        for pol in page["Policies"]:
            doc = iam.get_policy_version(
                PolicyArn=pol["Arn"], VersionId=pol["DefaultVersionId"]
            )["PolicyVersion"]["Document"]
            findings.append(_admin_finding(f"policy/{pol['PolicyName']}", doc))

    # Inline policies on roles (skip AWS service-linked roles we don't own)
    for page in iam.get_paginator("list_roles").paginate():
        for role in page["Roles"]:
            if role["Path"].startswith("/aws-service-role/"):
                continue
            for name in iam.list_role_policies(RoleName=role["RoleName"])["PolicyNames"]:
                doc = iam.get_role_policy(RoleName=role["RoleName"], PolicyName=name)["PolicyDocument"]
                findings.append(_admin_finding(f"role/{role['RoleName']} (inline: {name})", doc))

    # Inline policies on users
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            for name in iam.list_user_policies(UserName=user["UserName"])["PolicyNames"]:
                doc = iam.get_user_policy(UserName=user["UserName"], PolicyName=name)["PolicyDocument"]
                findings.append(_admin_finding(f"user/{user['UserName']} (inline: {name})", doc))

    return findings


def _admin_finding(resource, document):
    bad = grants_full_admin(document)
    return Finding("CIS-1.16", resource, "FAIL" if bad else "PASS",
                   "Allows Action '*' on Resource '*'" if bad else "No '*:*' statement")
