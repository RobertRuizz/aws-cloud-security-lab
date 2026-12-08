import json
import os

import boto3
import pytest
from moto import mock_aws


@pytest.fixture(autouse=True)
def fake_credentials(monkeypatch):
    """Guarantee tests can never touch a real AWS account."""
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_SESSION_TOKEN": "testing", "AWS_DEFAULT_REGION": "us-east-1"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("AWS_PROFILE", raising=False)


@pytest.fixture
def session():
    with mock_aws():
        yield boto3.Session(region_name="us-east-1")


def https_only_policy(bucket):
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]})


@pytest.fixture
def lab_account(session):
    """Mirror of the real lab: hardened resources plus the 'insecure' folder."""
    s3 = session.client("s3")
    # Hardened data bucket
    s3.create_bucket(Bucket="cloudsec-lab-data")
    s3.put_public_access_block(Bucket="cloudsec-lab-data", PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_versioning(Bucket="cloudsec-lab-data", VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_policy(Bucket="cloudsec-lab-data", Policy=https_only_policy("cloudsec-lab-data"))
    # Insecure bucket: public access block all off, no policy, no versioning
    s3.create_bucket(Bucket="cloudsec-lab-insecure")
    s3.put_public_access_block(Bucket="cloudsec-lab-insecure", PublicAccessBlockConfiguration={
        "BlockPublicAcls": False, "IgnorePublicAcls": False,
        "BlockPublicPolicy": False, "RestrictPublicBuckets": False})

    iam = session.client("iam")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]})
    iam.create_role(RoleName="cloudsec-lab-app-role", AssumeRolePolicyDocument=trust)
    iam.put_role_policy(RoleName="cloudsec-lab-app-role", PolicyName="data-bucket-access",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                            "Effect": "Allow", "Action": ["s3:GetObject"],
                            "Resource": "arn:aws:s3:::cloudsec-lab-data/*"}]}))
    iam.create_role(RoleName="cloudsec-lab-INSECURE-wildcard-role", AssumeRolePolicyDocument=trust)
    iam.put_role_policy(RoleName="cloudsec-lab-INSECURE-wildcard-role", PolicyName="INSECURE-full-admin",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                            "Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    # A console user without MFA
    iam.create_user(UserName="no-mfa-user")
    iam.create_login_profile(UserName="no-mfa-user", Password="Testing123!Testing")

    ec2 = session.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="cloudsec-lab-INSECURE-open-admin",
                                   Description="test", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    return session
