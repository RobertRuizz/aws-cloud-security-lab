# Risk Acceptance Register

Checkov findings that were reviewed and **accepted** instead of fixed.
Each one is suppressed in code with an inline `#checkov:skip` comment that
points back to its ID here, so every exception is traceable.

| ID | Checkov check | What it wants | Resources | Decision and rationale | Compensating control | Review |
|---|---|---|---|---|---|---|
| RA-01 | CKV_AWS_18 | S3 server access logging | `tf_state`, `data` buckets | **Accept.** A logging bucket would itself need a logging bucket. | CloudTrail S3 data events (Stage 5) record object-level access | Stage 5 |
| RA-02 | CKV_AWS_144 | Cross-region replication | `tf_state`, `data` buckets | **Accept.** Doubles storage cost; lab data is not business-critical. | Versioning plus a 90-day lifecycle allow recovery of deleted or overwritten objects | Annual |
| RA-03 | CKV_AWS_145 | Customer-managed KMS encryption | `tf_state`, `data` buckets | **Accept.** SSE-S3 (AES-256) encrypts at rest; a KMS key costs $1/month. | HTTPS-only bucket policy; public access fully blocked | Annual |
| RA-04 | CKV2_AWS_62 | S3 event notifications | `tf_state`, `data` buckets | **Accept.** Nothing consumes the events yet. | EventBridge auto-remediation (Stage 7) uses CloudTrail events instead | Stage 7 |
| RA-05 | CKV2_AWS_11 | VPC flow logs | `lab` VPC | **Defer.** No instances, so no traffic to log yet. | Planned for Stage 5 | Stage 5 |
| RA-06 | CKV2_AWS_5 | Security group attached to a resource | `app` security group | **Accept.** The lab runs no instances to keep cost at $0. | Group is least-privilege (SSH from VPC only, HTTPS out only) | When compute is added |

## Fixed instead of accepted

| Checkov check | Fix |
|---|---|
| CKV2_AWS_61, CKV_AWS_300 | Added S3 lifecycle rules: expire old versions after 90 days, abort failed uploads after 7 days |
| CKV_AWS_394 | Removed the Availability Zone lookup; the subnet now uses a fixed zone |

## Process

1. Every finding is triaged: **fix**, or **accept with a written reason**.
2. An accepted finding gets an ID here and an inline skip comment that cites the ID.
3. A skip without a register entry should be rejected in code review.
4. Entries are re-reviewed on the date or stage listed.
