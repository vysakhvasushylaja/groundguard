# GroundGuard
![ci](https://github.com/vysakhvasushylaja/groundguard/actions/workflows/ci.yml/badge.svg)

Detection and response for a cloud-hosted satellite ground segment on AWS,
built as infrastructure-as-code (Terraform).

**Status: work in progress.** Seven detection rules are implemented and tested with negative controls (see Evaluation below). More rules are planned.

## Why
Satellite ground segments are increasingly hosted in the cloud. The ground
segment is a more common attack path than the spacecraft itself, so cloud
audit logs are a primary detection source.

GroundGuard watches two things: the **cloud environment** that would handle
satellite data (risky AWS configuration changes) and the **ingest path**
(forged or replayed telemetry packets).

## Implemented
- AWS CloudTrail trail (single region, eu-west-2) with log file validation
- Private, encrypted (AES256) S3 log bucket with public access fully blocked
- Bucket policy restricted to the CloudTrail service for this trail only
- 30-day log retention (cost control)
- Seven hand-written detection rules (EventBridge, then SNS email alerts):
  1. CloudTrail logging stopped or tampered with
  2. Log bucket tampering
  3. S3 public exposure
  4. Security group opened to 0.0.0.0/0
  5. Tampering with the alerting path (`groundguard-*` rules and topics)
  6. SNS `Unsubscribe` on `groundguard-*` topics
  7. Forged or replayed telemetry at the ingest endpoint
- A second SNS topic (`groundguard-watchdog`) as an independent alert channel
- Telemetry ingest endpoint (rule 7), see below
- Everything defined in Terraform; no long-lived access keys (temporary
  credentials via `aws login`)
- CI on every push (GitHub Actions): `terraform fmt` and `validate`,
  secret scanning with gitleaks, and Python unit tests for the verifier

## Ingest endpoint (rule 7)
A Lambda Function URL accepts signed telemetry packets from known nodes.

- Each packet is signed with HMAC-SHA-256 over canonical JSON (sorted keys,
  no whitespace). The sequence number is inside the signed packet.
- The HMAC is checked **before** the sequence counter, so an attacker cannot
  advance or probe the counter without a valid key.
- A per-node counter in DynamoDB is updated with an atomic conditional write.
  A packet whose sequence number is not higher than the last one is a replay.
- Clients only see a generic `accepted: true/false` (HTTP 200 or 403). The
  real reason (`ok`, `replay`, `bad_hmac`, `unknown_node`, `malformed`) goes
  to the logs.
- Alerts are raised only for known nodes with `bad_hmac` or `replay`, at most
  one per node and reason per minute. Unknown nodes are logged only.
- Node keys are random 32-byte values in SSM Parameter Store (SecureString).
  The Lambda role is least privilege.
- Nodes `SAT-01` and `SAT-02` are **simulated**. No real satellite signals
  flow through this system yet.

## Planned
- More detection rules: new access keys (IAM events), root use, unusual
  API-call bursts, IPv6 and `ModifySecurityGroupRules` for rule 4
- A key-rotation procedure for ingest nodes
- A web console for triaging alerts with a human analyst making the
  decisions (response actions only with explicit confirmation)
- A real receiver node (RTL-SDR, receive only) sending signed packets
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
python3 -m unittest discover -s ingest -v   # unit tests for the verifier
python3 tools/ingest_smoke_test.py          # end-to-end test against a deployed endpoint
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
| 5 | `DisableRule`, `RemoveTargets`, `DeleteRule` on a `groundguard-` rule; `DeleteTopic` on a `groundguard-` topic | T1562.008 | Rules matched all 4 actions (EventBridge metrics); alert emails seen for 3 of 4 (DeleteRule email not located) | < 1 min |
| 5n | Negative control: same calls on `other-test-*` names | n/a | No alert, metrics unchanged (correct) | n/a |
| 6 | `Unsubscribe` on a subscription of a `groundguard-` topic | T1562 | Yes, first attempt (ALERT and WATCHDOG emails) | < 1 min |
| 6n | Negative control: `Unsubscribe` on an `other-test-*` topic | n/a | No alert, EventBridge metric unchanged (correct) | n/a |
| 7 | Tampered telemetry packet sent to the ingest endpoint (altitude changed after signing) | T1565.002 | Yes: rejected, `bad_hmac` alert | < 1 min |
| 7r | Replay of a valid, signed packet (same sequence number) | n/a | Yes: rejected, `replay` alert | < 1 min |
| 7n | Negative control: packet from an unknown node | n/a | Rejected and logged, no alert (by design) | n/a |

## Lessons learned

- **A false negative found by testing.** My first version of rule 3 used the event name `DeletePublicAccessBlock` (the S3 API name). CloudTrail actually records `DeleteBucketPublicAccessBlock`, so the first test raised no alert. I found the real name with `aws cloudtrail lookup-events`, fixed rules 2 and 3, applied, and the second test alerted. Lesson: verify event names against real CloudTrail output before writing a rule.
- Rule 2 had the same wrong name. I did not test it directly on the real log bucket because that would weaken log protection; the same event name was confirmed by test 3.
- Applying the lesson: for rule 4 I ran the action first, read the real event name and the `cidrIp` field path from CloudTrail, then wrote the pattern. It detected on the first attempt, and a private-CIDR negative control raised no alert.
- Counting alert emails is unreliable (SNS emails share one subject and Gmail threads them). The EventBridge TriggeredRules metric is a better ground truth for whether a rule matched.
- An unconfirmed SNS email subscription silently receives nothing: my first watchdog test produced no WATCHDOG emails until I confirmed the subscription.

## Known limitations

- Terraform's own applies also modify the log bucket policy and will trigger rule 2 (an expected false positive).
- Only seven rules so far; false-positive rate and cost are not yet measured.
- Rule 6 was tested with an authenticated API `Unsubscribe` only. The anonymous "unsubscribe" link inside an alert email was not tested, and Terraform changes to a subscription also trigger it.
- The ingest endpoint (rule 7) is a public Lambda Function URL protected only by HMAC. Alerts are throttled to one per node and reason per minute, but requests are not rate limited. Node keys are per node and stored in SSM Parameter Store; rotation is manual, and a stolen key lets an attacker forge packets for that node until it is rotated.
- Ingest nodes are simulated; the packet format will need adapting for real receiver data.
- Rule 5 fires on any `groundguard-*` rule or topic change, including my own Terraform: in the first hour it matched 7 times, mostly `SetTopicAttributes` from one `terraform apply`.
- Rule 4 matches IPv4 `0.0.0.0/0` on `AuthorizeSecurityGroupIngress` only; IPv6 `::/0` and `ModifySecurityGroupRules` are not covered yet.
- IAM events such as `CreateAccessKey` are delivered in us-east-1, so they need a different approach in this eu-west-2-only account.

## Threat model

**Scope.** One AWS account (eu-west-2) that would host a satellite ground-segment workload. GroundGuard watches control-plane activity (API calls) and the telemetry ingest path, not RF traffic. The RF and telemetry-content layer (anomaly detection) is covered by a separate project (LEO Telemetry Guard); the two are not integrated yet.

**Assets.** (1) The audit trail and its log bucket (integrity), (2) data buckets (confidentiality), (3) the network perimeter (security groups), (4) the alert channel itself, (5) the integrity and freshness of ingested telemetry.

**Adversary.** Someone with valid AWS credentials (stolen keys, or an insider) who wants to hide their activity, expose data, or open services to the internet; or a network attacker who can reach the public ingest URL and tries to inject, modify or replay telemetry.

| Threat | MITRE ATT&CK | Rule | Status |
|--------|--------------|------|--------|
| Disable or stop audit logging | T1562.008 | cloudtrail-tampering | Tested, detected |
| Tamper with the log bucket (policy, public access block, deletion) | T1562.008 | log-bucket-tampering | `PutBucketPublicAccessBlock` tested; delete events not tested directly on the real log bucket |
| Make storage publicly accessible | T1530 | s3-public-exposure | Tested, detected (after a fix) |
| Open a security group to 0.0.0.0/0 | T1562.007 | sg-open-to-world | Tested, detected, plus a negative control |
| Tamper with the alerting path (rules, targets, SNS topics) | T1562.008 | groundguard-monitor-* | Tested (see Evaluation) |
| Remove an alert subscriber (SNS `Unsubscribe`) | T1562 | groundguard-monitor-* | Tested, detected, plus a negative control; email-link unsubscribe not tested |
| Forge, modify or replay telemetry at the ingest endpoint | T1565.002 | ingest Lambda | Tested: `bad_hmac` and `replay` rejected and alerted; unknown node logged |

**Not covered yet (known gaps).**
- An attacker with full admin rights could still remove the whole alerting path. The second topic (`groundguard-watchdog`) gives a second channel, but this is not a complete defence.
- IAM events such as `CreateAccessKey` (delivered in us-east-1, outside this account's single region).
- Credential misuse patterns (console login without MFA, unusual API bursts) and data-exfiltration volume.
- Request flooding of the ingest URL, and theft of a node key.

**Assumptions.** CloudTrail delivers events within minutes; the alert email address is not itself compromised; the AWS control plane is trusted.
