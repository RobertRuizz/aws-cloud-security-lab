"""
Command line entry point.

    python -m cspm                      # scan with your current AWS login
    python -m cspm --profile lab        # pick a profile
    python -m cspm --fail-on CRITICAL   # only exit non-zero on CRITICAL

Exit codes: 0 = no failures at/above --fail-on, 1 = failures found, 2 = error.
"""
import argparse
import os
import sys

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from . import __version__, report
from .checks import ALL_CHECK_MODULES
from .frameworks import CONTROLS
from .models import SEVERITY_ORDER


def parse_args(argv=None):
    p = argparse.ArgumentParser(prog="cspm", description="AWS cloud security posture scanner")
    p.add_argument("--profile", help="AWS profile (default: AWS_PROFILE or environment credentials)")
    p.add_argument("--region", default=None, help="AWS Region (default: profile/env, else us-east-1)")
    p.add_argument("--output-dir", default="reports", help="Where to write report files")
    p.add_argument("--fail-on", default="HIGH", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"],
                   help="Exit 1 if any failed check is at or above this severity")
    p.add_argument("--version", action="version", version=f"cspm {__version__}")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        session = boto3.Session(profile_name=args.profile)
        region = args.region or session.region_name or "us-east-1"
        session = boto3.Session(profile_name=args.profile, region_name=region)
        identity = session.client("sts").get_caller_identity()
    except (BotoCoreError, ClientError) as err:
        print(f"ERROR: could not authenticate to AWS: {err}", file=sys.stderr)
        print("Hint: run `aws login --profile lab` first.", file=sys.stderr)
        return 2

    findings = []
    for module in ALL_CHECK_MODULES:
        name = module.__name__.rsplit(".", 1)[-1]
        try:
            findings += module.run(session)
        except ClientError as err:
            # One failing service (e.g. missing permission) shouldn't kill the scan
            print(f"WARNING: {name} checks skipped: {err.response['Error']['Code']}", file=sys.stderr)

    rows = report.enrich(findings, CONTROLS)
    summary = report.summarize(rows)
    meta = {
        "account": identity["Account"],
        "identity": identity["Arn"],
        "region": region,
        "scanned_at": report.now_utc(),
        "scanner_version": __version__,
    }

    report.print_console(rows, summary, meta["account"], region)
    os.makedirs(args.output_dir, exist_ok=True)
    stamp = meta["scanned_at"].replace(":", "").replace("-", "")
    json_path = os.path.join(args.output_dir, f"posture-{stamp}.json")
    md_path = os.path.join(args.output_dir, f"posture-{stamp}.md")
    report.write_json(json_path, rows, summary, meta)
    report.write_markdown(md_path, rows, summary, meta)
    print(f"Reports written: {json_path}\n                 {md_path}")

    if args.fail_on == "NONE":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    blocking = [r for r in rows if r["status"] == "FAIL" and SEVERITY_ORDER[r["severity"]] >= threshold]
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
