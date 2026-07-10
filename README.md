# IAM Security Auditor Tool

A Python/Boto3 tool that performs deep security audits of AWS IAM configurations, maps findings to the CIS AWS Foundations Benchmark, detects privilege escalation paths, and correlates events with CloudTrail — all triggered automatically via Lambda + CloudWatch.

---

## What it checks

| # | Module | What it finds |
|---|--------|---------------|
| 1 | Root account security | Active root access keys, root MFA disabled |
| 2 | MFA enforcement | Console users with no MFA device |
| 3 | Stale access keys | Keys unused or never used for 90+ days |
| 4 | Admin / wildcard policies | Policies with Action: * |
| 5 | Inline policies | Users with inline policies (hard to audit) |
| 6 | Password policy | Weak length, no reuse prevention, no expiry |
| 7 | **Access key usage analysis** | Keys used from unexpected regions |
| 8 | **CloudTrail correlation** | Root logins, inactive console users, risky events (DeleteTrail, CreateUser, etc.) |
| 9 | **Policy document analysis** | Resource: * on sensitive actions, NotAction misuse, missing Condition blocks |
| 10 | **Privilege escalation detection** | 20+ known escalation combos (PassRole, AttachPolicy, CreateAccessKey...) |
| 11 | **IAM role audit** | Wildcard trust policies, cross-account roles without ExternalId, unused roles, roles with AdministratorAccess |
| 12 | **CIS Benchmark mapping** | Every finding maps to its CIS AWS Foundations Benchmark control ID |

---

## Architecture

```
Local CLI (local_runner.py)
        │
        ▼ boto3 API calls
AWS IAM API ──────────────────────────────────────┐
                                                   ▼
                                        Lambda (audit engine)
                                       /         |          \
                                      ▼          ▼           ▼
                                   S3 bucket  DynamoDB    SNS topic
                                   (reports)  (history)  (email alert)
                                              
CloudWatch Events ──► Lambda  (daily scheduled trigger)
CloudTrail ──────────► Lambda  (event lookup for correlation)
```

---

## Tech stack

```
Language:      Python 3.12
Libraries:     boto3
AWS Services:  IAM, Lambda, S3, DynamoDB, SNS, CloudTrail, CloudWatch Events
```

---

## Setup

### 1. AWS prerequisites

Create these before deploying:

| Resource | Name |
|----------|------|
| S3 bucket | `iam-audit-reports-<yourname>` |
| DynamoDB table | `IAMAuditHistory` (PK: `audit_id` String, SK: `timestamp` String) |
| SNS topic | `IAMAuditAlerts` (subscribe your email) |
| IAM role for Lambda | `LambdaIAMAuditorRole` |

Policies to attach to `LambdaIAMAuditorRole`:
- `IAMReadOnlyAccess`
- `AmazonS3FullAccess`
- `AmazonDynamoDBFullAccess`
- `AmazonSNSFullAccess`
- `AWSCloudTrailReadOnlyAccess`
- `CloudWatchLogsFullAccess`

### 2. Deploy to Lambda

```bash
zip deployment.zip lambda_function.py
```

Lambda console → Create function → Python 3.12 → use `LambdaIAMAuditorRole`  
Upload `deployment.zip` → Set timeout to 3 minutes.

### 3. Set environment variables in Lambda

| Variable | Value |
|----------|-------|
| `S3_BUCKET` | `iam-audit-reports-<yourname>` |
| `DYNAMO_TABLE` | `IAMAuditHistory` |
| `SNS_TOPIC_ARN` | ARN from SNS console |
| `CLOUDTRAIL_DAYS` | `7` (optional, default 7) |

### 4. Add CloudWatch scheduled trigger

Lambda → Add trigger → EventBridge → rate(1 day)

---

## Local usage

```bash
pip install boto3
aws configure  # or set AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY

# Run full audit, print to terminal
python local_runner.py

# Save report to JSON
python local_runner.py --output report.json

# Show only critical findings
python local_runner.py --severity CRITICAL

# Show CIS benchmark compliance summary
python local_runner.py --cis

# Run audit + upload to S3 + send SNS alert
python local_runner.py --s3 --sns
```

---

## Example output

```
════════════════════════════════════════════════════════════
   IAM Security Auditor — Full Scan
════════════════════════════════════════════════════════════

[ 1/12] Root account security
[ 2/12] MFA on users
...

Scan complete
  Total findings : 14
  Critical       : 3
  High           : 5
  Medium         : 4
  Low            : 2

[CRITICAL]  [CIS 1.4 L1]  root
  Issue : Root account has active access keys
  Fix   : Delete root access keys immediately. Use IAM users or roles.

[CRITICAL]  [CIS 1.22 L2]  user/dev-deploy
  Issue : Privilege escalation path detected via: iam:PassRole, lambda:CreateFunction, lambda:InvokeFunction
  Fix   : Remove the combination of permissions that enables privilege escalation.
...

CIS AWS Foundations Benchmark — IAM Controls
────────────────────────────────────────────────────────────
  FAIL  CIS 1.4 (L1)  Ensure no root user account access key exists
  PASS  CIS 1.5 (L1)  Ensure MFA is enabled for the root user account
  FAIL  CIS 1.10 (L1) Ensure MFA is enabled for all IAM users with console password
  ...

  Controls: 9 PASS  /  5 FAIL
```

---

## What I learned

- How to use Boto3 paginator patterns for IAM APIs
- Privilege escalation techniques used by real attackers (based on Rhino Security Labs research)
- CIS AWS Foundations Benchmark structure (Level 1 vs Level 2 controls)
- How to correlate IAM activity with CloudTrail events programmatically
- Lambda environment variable management and IAM role scoping

---

## GitHub

[github.com/Shaurya-Chauhan-16/iam-security-auditor](https://github.com/Shaurya-Chauhan-16/iam-security-auditor)