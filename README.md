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
