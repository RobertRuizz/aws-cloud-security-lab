"""Network checks: security groups exposing admin ports, default SGs."""
from ..models import Finding

ADMIN_PORTS = (22, 3389)


def run(session):
    ec2 = session.client("ec2")
    findings = []
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for sg in page["SecurityGroups"]:
            label = f"{sg['GroupId']} ({sg['GroupName']}, {sg.get('VpcId', 'no-vpc')})"
            findings += check_admin_ports(sg, label)
            if sg["GroupName"] == "default":
                findings.append(check_default_sg(sg, label))
    return findings


def _exposed_ports(rule):
    """Which admin ports does this rule cover? Protocol '-1' means all traffic."""
    if rule.get("IpProtocol") == "-1":
        return list(ADMIN_PORTS)
    if rule.get("IpProtocol") not in ("tcp", "6"):
        return []
    lo, hi = rule.get("FromPort", 0), rule.get("ToPort", 65535)
    return [p for p in ADMIN_PORTS if lo <= p <= hi]


def check_admin_ports(sg, label):
    """CIS 5.2 (IPv4) and 5.3 (IPv6)"""
    open_v4, open_v6 = set(), set()
    for rule in sg.get("IpPermissions", []):
        ports = _exposed_ports(rule)
        if not ports:
            continue
        if any(r.get("CidrIp") == "0.0.0.0/0" for r in rule.get("IpRanges", [])):
            open_v4.update(ports)
        if any(r.get("CidrIpv6") == "::/0" for r in rule.get("Ipv6Ranges", [])):
            open_v6.update(ports)
    return [
        Finding("CIS-5.2", label, "FAIL" if open_v4 else "PASS",
                f"Open to 0.0.0.0/0 on port(s) {sorted(open_v4)}" if open_v4 else "No admin ports open to 0.0.0.0/0"),
        Finding("CIS-5.3", label, "FAIL" if open_v6 else "PASS",
                f"Open to ::/0 on port(s) {sorted(open_v6)}" if open_v6 else "No admin ports open to ::/0"),
    ]


def check_default_sg(sg, label):
    """CIS 5.4"""
    rules = len(sg.get("IpPermissions", [])) + len(sg.get("IpPermissionsEgress", []))
    return Finding("CIS-5.4", label, "PASS" if rules == 0 else "FAIL",
                   f"{rules} rule(s) on the default security group")
