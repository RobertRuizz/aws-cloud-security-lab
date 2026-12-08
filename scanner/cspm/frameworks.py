"""
Control catalog: each check maps to CIS, NIST SP 800-53 Rev. 5 and SOC 2.

The scanner only decides PASS/FAIL. Everything an auditor or manager needs
(why it matters, which frameworks it satisfies, how to fix it) lives here,
so mappings can be reviewed and changed without touching check logic.
"""

CONTROLS = {
    # ---------------------------------------------------------------- IAM
    "CIS-1.4": {
        "title": "Root user has no access keys",
        "severity": "CRITICAL",
        "cis": "CIS AWS Foundations 1.4",
        "nist": ["AC-6(2)", "IA-2"],
        "soc2": ["CC6.1"],
        "remediation": "Delete root access keys: root user > Security credentials > Access keys.",
    },
    "CIS-1.5": {
        "title": "MFA is enabled for the root user",
        "severity": "CRITICAL",
        "cis": "CIS AWS Foundations 1.5",
        "nist": ["IA-2(1)"],
        "soc2": ["CC6.1"],
        "remediation": "Assign an MFA device to the root user.",
    },
    "CIS-1.10": {
        "title": "MFA is enabled for every IAM user with console access",
        "severity": "HIGH",
        "cis": "CIS AWS Foundations 1.10",
        "nist": ["IA-2(1)"],
        "soc2": ["CC6.1"],
        "remediation": "Assign an MFA device to the user, or remove their console password.",
    },
    "CIS-1.16": {
        "title": "No IAM policy grants full '*:*' administrative privileges",
        "severity": "HIGH",
        "cis": "CIS AWS Foundations 1.16",
        "nist": ["AC-6", "AC-6(10)"],
        "soc2": ["CC6.1", "CC6.3"],
        "remediation": "Replace Action '*' / Resource '*' with the specific actions and resources needed.",
    },
    # ----------------------------------------------------------------- S3
    "CIS-2.1.1": {
        "title": "S3 bucket policy denies requests that are not over HTTPS",
        "severity": "MEDIUM",
        "cis": "CIS AWS Foundations 2.1.1",
        "nist": ["SC-8", "SC-8(1)"],
        "soc2": ["CC6.7"],
        "remediation": "Add a bucket policy statement that denies s3:* when aws:SecureTransport is false.",
    },
    "CIS-2.1.4": {
        "title": "S3 Block Public Access is fully enabled",
        "severity": "HIGH",
        "cis": "CIS AWS Foundations 2.1.4",
        "nist": ["AC-3", "AC-21", "SC-7"],
        "soc2": ["CC6.1", "CC6.6"],
        "remediation": "Turn on all four Block Public Access settings on the bucket (or for the whole account).",
    },
    "LAB-S3-VER": {
        "title": "S3 bucket versioning is enabled",
        "severity": "LOW",
        "cis": "Lab baseline (not in CIS)",
        "nist": ["CP-9", "SI-12"],
        "soc2": ["A1.2"],
        "remediation": "Enable versioning so deleted or overwritten objects can be recovered.",
    },
    # ------------------------------------------------------------ Logging
    "CIS-3.1": {
        "title": "A multi-Region CloudTrail trail is enabled and logging",
        "severity": "HIGH",
        "cis": "CIS AWS Foundations 3.1",
        "nist": ["AU-2", "AU-12"],
        "soc2": ["CC7.2"],
        "remediation": "Create a multi-Region trail and start logging (built in Stage 5 of this lab).",
    },
    # ------------------------------------------------------------ Network
    "CIS-5.2": {
        "title": "No security group allows admin ports (22, 3389) from 0.0.0.0/0",
        "severity": "HIGH",
        "cis": "CIS AWS Foundations 5.2",
        "nist": ["SC-7", "CM-7"],
        "soc2": ["CC6.6"],
        "remediation": "Restrict the rule's source to a known admin IP range, or use Session Manager instead of SSH/RDP.",
    },
    "CIS-5.3": {
        "title": "No security group allows admin ports (22, 3389) from ::/0",
        "severity": "HIGH",
        "cis": "CIS AWS Foundations 5.3",
        "nist": ["SC-7", "CM-7"],
        "soc2": ["CC6.6"],
        "remediation": "Restrict the rule's IPv6 source to a known admin range.",
    },
    "CIS-5.4": {
        "title": "Default security group of every VPC restricts all traffic",
        "severity": "MEDIUM",
        "cis": "CIS AWS Foundations 5.4",
        "nist": ["SC-7", "CM-7"],
        "soc2": ["CC6.6"],
        "remediation": "Remove every inbound and outbound rule from the VPC's default security group.",
    },
}
