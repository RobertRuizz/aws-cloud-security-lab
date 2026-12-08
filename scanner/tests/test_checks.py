import json

from cspm.__main__ import main
from cspm.checks import iam, logging_checks, network, s3
from cspm.checks.iam import grants_full_admin
from cspm.checks.network import _exposed_ports
from cspm.checks.s3 import denies_insecure_transport
from cspm.frameworks import CONTROLS


def failed(findings, control_id):
    return {f.resource for f in findings if f.control_id == control_id and f.status == "FAIL"}


def passed(findings, control_id):
    return {f.resource for f in findings if f.control_id == control_id and f.status == "PASS"}


# ---------------------------------------------------------------- pure logic
def test_wildcard_admin_detection():
    assert grants_full_admin({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    assert grants_full_admin({"Statement": {"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}})
    assert not grants_full_admin({"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]})
    assert not grants_full_admin({"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]})


def test_url_encoded_policy_is_decoded():
    assert grants_full_admin("%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C"
                             "%22Action%22%3A%22%2A%22%2C%22Resource%22%3A%22%2A%22%7D%5D%7D")


def test_port_ranges_and_all_traffic():
    assert _exposed_ports({"IpProtocol": "-1"}) == [22, 3389]
    assert _exposed_ports({"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535}) == [22, 3389]
    assert _exposed_ports({"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443}) == []
    assert _exposed_ports({"IpProtocol": "udp", "FromPort": 22, "ToPort": 22}) == []


def test_https_policy_detection():
    good = {"Statement": [{"Effect": "Deny", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}
    bad = {"Statement": [{"Effect": "Allow", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}
    assert denies_insecure_transport(good)
    assert not denies_insecure_transport(bad)


def test_every_control_is_fully_mapped():
    for cid, c in CONTROLS.items():
        for key in ("title", "severity", "cis", "nist", "soc2", "remediation"):
            assert c.get(key), f"{cid} missing {key}"


# ------------------------------------------------- against a mocked account
def test_iam_findings(lab_account):
    f = iam.run(lab_account)
    assert "role/cloudsec-lab-INSECURE-wildcard-role (inline: INSECURE-full-admin)" in failed(f, "CIS-1.16")
    assert "role/cloudsec-lab-app-role (inline: data-bucket-access)" in passed(f, "CIS-1.16")
    assert "iam-user/no-mfa-user" in failed(f, "CIS-1.10")


def test_s3_findings(lab_account):
    f = s3.run(lab_account)
    assert "s3://cloudsec-lab-insecure" in failed(f, "CIS-2.1.4")
    assert "s3://cloudsec-lab-insecure" in failed(f, "CIS-2.1.1")
    assert "s3://cloudsec-lab-insecure" in failed(f, "LAB-S3-VER")
    for cid in ("CIS-2.1.4", "CIS-2.1.1", "LAB-S3-VER"):
        assert "s3://cloudsec-lab-data" in passed(f, cid)


def test_network_findings(lab_account):
    f = network.run(lab_account)
    assert any("cloudsec-lab-INSECURE-open-admin" in r for r in failed(f, "CIS-5.2"))
    assert not any("cloudsec-lab-INSECURE-open-admin" in r for r in failed(f, "CIS-5.3"))


def test_default_sg_check_fails_when_rules_present(lab_account):
    # AWS (and moto) create default SGs with an allow-all-outbound rule
    f = network.run(lab_account)
    assert failed(f, "CIS-5.4")


def test_cloudtrail_missing_fails(lab_account):
    assert failed(logging_checks.run(lab_account), "CIS-3.1") == {"account"}


def test_cloudtrail_multiregion_logging_passes(lab_account):
    lab_account.client("s3").create_bucket(Bucket="trail-logs")
    ct = lab_account.client("cloudtrail")
    ct.create_trail(Name="org-trail", S3BucketName="trail-logs", IsMultiRegionTrail=True)
    ct.start_logging(Name="org-trail")
    assert passed(logging_checks.run(lab_account), "CIS-3.1") == {"account"}


def test_end_to_end_reports_and_exit_code(lab_account, tmp_path):
    code = main(["--output-dir", str(tmp_path), "--fail-on", "HIGH"])
    assert code == 1  # HIGH findings present
    data = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert data["summary"]["failed"] > 0
    assert (next(tmp_path.glob("*.md")).read_text()).startswith("# Cloud Security Posture Report")
    assert main(["--output-dir", str(tmp_path), "--fail-on", "NONE"]) == 0
