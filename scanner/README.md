# cspm: AWS posture scanner

Checks a live AWS account against CIS AWS Foundations controls and maps every
result to NIST SP 800-53 Rev. 5 and SOC 2. Writes a console summary, a JSON
file and a Markdown report.

| Control | What it checks | Severity |
|---|---|---|
| CIS 1.4 | Root user has no access keys | CRITICAL |
| CIS 1.5 | Root user has MFA | CRITICAL |
| CIS 1.10 | Console users have MFA | HIGH |
| CIS 1.16 | No `*:*` admin policies we wrote | HIGH |
| CIS 2.1.1 | S3 buckets deny non-HTTPS requests | MEDIUM |
| CIS 2.1.4 | S3 Block Public Access fully on | HIGH |
| CIS 3.1 | Multi-Region CloudTrail is logging | HIGH |
| CIS 5.2 / 5.3 | No SSH/RDP open to 0.0.0.0/0 or ::/0 | HIGH |
| CIS 5.4 | Default security groups allow nothing | MEDIUM |
| Lab | S3 versioning enabled | LOW |

## Run locally

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest            # tests run against mocked AWS (moto), never a real account
aws login --profile lab
python -m cspm --profile lab
```

## Run in Docker

Short-lived credentials are passed in at run time; nothing is baked into the image.

```bash
docker build -t cspm-scanner:0.1.0 .
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  --env-file <(aws configure export-credentials --profile lab --format env-no-export) \
  -e AWS_REGION=us-east-1 \
  -v "$PWD/reports:/reports" \
  cspm-scanner:0.1.0
```

Exit codes: `0` nothing at or above `--fail-on` (default HIGH), `1` findings, `2` error.
