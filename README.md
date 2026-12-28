# GroundGuard

Detection and response for a cloud-hosted satellite ground segment on AWS,
built as infrastructure-as-code (Terraform).

**Status: work in progress.** Only the logging foundation is implemented so far.

## Why
Satellite ground segments are increasingly hosted in the cloud. The ground
segment is a more common attack path than the spacecraft itself, so cloud
audit logs are a primary detection source.

## Implemented
- AWS CloudTrail trail (single region, eu-west-2) with log file validation
- Private, encrypted (AES256) S3 log bucket with public access fully blocked
- Bucket policy restricted to the CloudTrail service for this trail only
- 30-day log retention (cost control)
- Everything defined in Terraform; no long-lived access keys (temporary
  credentials via `aws login`)

## Planned
- Detection rules: CloudTrail logging stopped, new access keys, root use,
  public S3 bucket, unusual API-call bursts
- Alerting (EventBridge, Lambda, SNS)
- HMAC and sequence-number checks on a telemetry ingest API
  (from my LEO Telemetry Guard project)
- Attack simulation only in my own sandbox account, with per-technique
  detection rate, false alarms and time-to-detect reported

## Design notes
- Built on the AWS Free Plan; services not available there (for example
  GuardDuty and Security Hub) are deliberately not used. Detections are
  written by hand.
- Monthly budget alert in place. Terraform state is never committed.

## Run
```bash
aws login --profile groundguard
terraform init && terraform plan
```

## Evaluation (work in progress)

Tests run in my own sandbox AWS account. Each test simulates one action and records whether an alert email arrived.

| # | Simulated action | MITRE ATT&CK | Detected | Time to detect |
|---|------------------|--------------|----------|----------------|
| 1 | CloudTrail `StopLogging` | T1562.008 | Yes | < 1 min |
| 2 | `PutBucketPublicAccessBlock` on the log bucket | T1562.008 | Yes | < 1 min |
| 3 | `DeleteBucketPublicAccessBlock` on a test bucket | T1530 (exposure risk) | Yes, after a fix (see below) | < 1 min |
| 4 | `AuthorizeSecurityGroupIngress` with `0.0.0.0/0` | T1562.007 | Yes, first attempt | < 1 min |
| 4n | Negative control: same call with `10.0.0.0/8` | n/a | No alert (correct) | n/a |

## Lessons learned

- **A false negative found by testing.** My first version of rule 3 used the event name `DeletePublicAccessBlock` (the S3 API name). CloudTrail actually records `DeleteBucketPublicAccessBlock`, so the first test raised no alert. I found the real name with `aws cloudtrail lookup-events`, fixed rules 2 and 3, applied, and the second test alerted. Lesson: verify event names against real CloudTrail output before writing a rule.
- Rule 2 had the same wrong name. I did not test it directly on the real log bucket because that would weaken log protection; the same event name was confirmed by test 3.
- Applying the lesson: for rule 4 I ran the action first, read the real event name and the `cidrIp` field path from CloudTrail, then wrote the pattern. It detected on the first attempt, and a private-CIDR negative control raised no alert.

## Known limitations

- Terraform's own applies also modify the log bucket policy and will trigger rule 2 (an expected false positive).
- Only four rules so far; false-positive rate and cost are not yet measured.
- Rule 4 matches IPv4 `0.0.0.0/0` on `AuthorizeSecurityGroupIngress` only; IPv6 `::/0` and `ModifySecurityGroupRules` are not covered yet.
- IAM events such as `CreateAccessKey` are delivered in us-east-1, so they need a different approach in this eu-west-2-only account.
