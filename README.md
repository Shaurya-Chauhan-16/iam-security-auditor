# 🔐 IAM Security Auditor

Automated AWS IAM security auditing tool built in **Python** with **Boto3**. It scans an AWS account's IAM configuration, flags misconfigurations against the **CIS AWS Foundations Benchmark**, and produces JSON/HTML reports — runnable locally as a CLI, or deployed as a single AWS Lambda function.

---

## 📖 Overview

Misconfigured IAM identities are one of the most common causes of AWS security incidents — missing MFA, stale access keys, overly permissive policies, and weak password policies rarely get caught until it's too late.

This tool runs a full IAM audit in one pass: it inspects users, roles, policies, access keys, and account settings, correlates some checks against CloudTrail, maps every finding to a CIS control, and outputs a severity-ranked report you can read in the terminal, save as JSON/HTML, push to S3, log to DynamoDB, or alert on via SNS.

It supports both a **single account** (using your local/Lambda execution credentials) and **multi-account** audits (via cross-account assume-role).

---

## ✨ Features

- 🔍 12 audit modules / 14 individual checks covering IAM users, roles, policies, keys, and password policy
- 📑 CIS AWS Foundations Benchmark (v1.4) pass/fail mapping for every finding
- 🚨 Severity levels: CRITICAL / HIGH / MEDIUM / LOW
- ☁ CloudTrail correlation (root logins, console login failures, key-related events)
- 🔑 Privilege-escalation detection (20+ known IAM permission combinations)
- 🏢 Multi-account auditing via cross-account IAM role assumption
- 📂 JSON and HTML report generation
- 💻 Full-featured CLI (`local_runner.py`) with colorized terminal output
- ☁ Optional AWS Lambda deployment (`lambda_handler`) for scheduled/automated runs
- 💾 Optional S3 report upload, DynamoDB history logging, SNS critical alerts

---

## 🔍 Security Checks

The `IAMAuditor` class runs these checks (grouped as printed by `run_all_checks`):

**1. Root account security**
- Root account has active access keys
- Root account MFA not enabled

**2. MFA enforcement**
- Console-enabled IAM users without an MFA device

**3. Stale access keys**
- Active keys unused for 90+ days
- Keys created 90+ days ago and never used

**4. Admin / wildcard policies**
- Customer-managed policies granting `Action: "*"`

**5. Inline policies**
- IAM users with inline (non-managed) policies attached

**6. Password policy**
- Minimum length below CIS-recommended 14 characters
- Password reuse prevention below 24
- Max password age missing or over 90 days

**7. Access key usage analysis**
- Keys last used from an unexpected AWS region (possible credential misuse)

**8. CloudTrail correlation**
- Root account console logins
- Repeated console login failures
- IAM key-related CloudTrail events

**9. Policy document analysis**
- `Resource: *` combined with sensitive actions
- Use of `NotAction` in policy statements
- Policy statements missing a `Condition` block

**10. Privilege escalation detection**
- Flags identities whose effective permissions match any of 20+ known IAM privilege-escalation action combinations (e.g. `iam:PassRole` + `lambda:CreateFunction`, `iam:CreateAccessKey`, `sts:AssumeRole`, etc.)

**11. IAM role audit**
- Overly permissive role trust policies
- Unused roles
- Roles with administrator access

**12. CIS Benchmark summary**
- Every finding above is mapped to a CIS AWS Foundations Benchmark v1.4 control (e.g. 1.4, 1.5, 1.8–1.16, 1.20–1.22, 3.6); a control is reported as PASS if no finding references it, FAIL otherwise.

---

# 📈 Severity Levels

| Severity | Meaning |
|----------|---------|
| CRITICAL | Root account exposure, `Action: "*"` policies |
| HIGH | Missing MFA, stale keys, no password policy |
| MEDIUM | Inline policies, region anomalies, weak policy config |
| LOW | Minor password policy gaps (e.g. max age) |

Severity is assigned per-check (not an additive numeric score) and rolled up into `critical` / `high` / `medium` / `low` counts in the final report.

---

# 📂 Project Structure

```text
iam-security-auditor
│
├── lambda_function.py    # IAMAuditor class, all checks, report builders, Lambda entry point
├── local_runner.py       # CLI wrapper for running audits from a terminal
├── requirements.txt
└── README.md
```

There's no separate `auditor/`, `checks/`, or `templates/` package — all audit logic, CIS mapping, JSON/HTML report generation, and the S3/DynamoDB/SNS helper functions live in `lambda_function.py`, imported by `local_runner.py` for local use.

---

# 🚀 Installation

Clone the repository

```bash
git clone https://github.com/yourusername/iam-security-auditor.git
cd iam-security-auditor
```

Install dependencies

```bash
pip install -r requirements.txt
```

Configure AWS credentials (needs IAM read access, plus CloudTrail read access for the CloudTrail-correlation checks)

```bash
aws configure
```

---

# ▶ Usage

Run a full audit and print results to the terminal:

```bash
python local_runner.py
```

Other flags:

```bash
python local_runner.py --output report.json    # save JSON report to disk
python local_runner.py --html report.html       # save HTML report to disk
python local_runner.py --severity CRITICAL      # show only findings of a given severity
python local_runner.py --cis                    # print CIS benchmark pass/fail summary
python local_runner.py --s3                     # upload JSON report to S3 (needs S3_BUCKET env var)
python local_runner.py --s3-html                # upload HTML report to S3
python local_runner.py --dynamo                 # save audit record to DynamoDB
python local_runner.py --sns                    # send an SNS alert if any CRITICAL findings exist
```

### Multi-account audits

```bash
python local_runner.py --accounts accounts.json --output report.json --html report.html
```

`accounts.json` format:

```json
[
  {"account_id": "111122223333", "role_arn": "arn:aws:iam::111122223333:role/IAMAuditorCrossAccountRole", "alias": "prod"},
  {"account_id": "444455556666", "role_arn": "arn:aws:iam::444455556666:role/IAMAuditorCrossAccountRole", "alias": "staging"},
  {"account_id": "999900001111", "role_arn": null, "alias": "management"}
]
```

`role_arn: null` runs the audit against the account you're already authenticated into (no assume-role call is made for that entry). One account failing (bad role, missing permissions) doesn't abort the run — it's recorded with an `error` field and the rest continue.

---

# ☁ Optional Lambda Deployment

`lambda_function.py` exposes a `lambda_handler(event, context)` entry point that runs the full audit, uploads the JSON report to S3, writes an audit record to DynamoDB, and sends an SNS alert if any CRITICAL findings are found — useful for wiring up to a scheduled EventBridge rule for periodic automated audits.

Configure via environment variables:

| Variable | Purpose | Default |
|----------|---------|---------|
| `S3_BUCKET` | Bucket for JSON/HTML report uploads | `iam-audit-reports` |
| `DYNAMO_TABLE` | DynamoDB table for audit history | `IAMAuditHistory` |
| `SNS_TOPIC_ARN` | SNS topic for critical-finding alerts | *(none — alerts skipped if unset)* |
| `CLOUDTRAIL_DAYS` | Lookback window for CloudTrail correlation checks | `7` |

---

# 🛠 AWS Services Used

| Service | Purpose |
|----------|----------|
| IAM | Core resource being audited |
| CloudTrail | Correlating root logins, login failures, and key events |
| Lambda | Optional scheduled/automated execution |
| S3 | Optional report storage (JSON/HTML) |
| DynamoDB | Optional audit history storage |
| SNS | Optional critical-finding email alerts |
| STS | Cross-account role assumption for multi-account audits |

---

# 💻 Tech Stack

- Python 3.13
- Boto3 / Botocore
- AWS Lambda (optional deployment target)

---

# 🔮 Possible Future Enhancements

- EventBridge scheduled triggers + Step Functions orchestration
- AWS Config / Security Hub as additional detection sources
- API Gateway + human-approval workflow for auto-remediation
- CloudWatch dashboards for audit history trends
- PDF compliance reports
- Slack / Microsoft Teams notifications
- Terraform / CloudFormation deployment templates

---

# 👨‍💻 Author

**Shaurya Chauhan**

---

# 📜 License

This project is licensed under the MIT License.

---

<p align="center">
⭐ If you found this project useful, consider giving it a star on GitHub.
</p>
