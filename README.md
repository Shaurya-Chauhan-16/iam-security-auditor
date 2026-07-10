# 🔐 IAM Security Auditor & Compliance Reporter

<p align="center">
  <img src="assets/architecture.png" alt="Architecture" width="100%">
</p>

<p align="center">
An automated AWS IAM Security Auditing and Compliance Reporting solution built using <b>Python</b>, <b>Boto3</b>, and <b>AWS Services</b> to identify security risks, generate compliance reports, calculate risk scores, and support automated or human-approved remediation.
</p>

---

## 📖 Overview

Misconfigured IAM identities are one of the most common causes of AWS security incidents. Organizations often struggle to continuously monitor IAM users, roles, access keys, MFA status, and permissions across multiple AWS accounts.

The **IAM Security Auditor & Compliance Reporter** automates this process by scanning AWS IAM resources, detecting security misconfigurations, assigning risk scores, generating compliance reports, and optionally initiating remediation workflows.

The project is designed around AWS event-driven architecture using CloudTrail, EventBridge, Step Functions, Lambda, DynamoDB, SNS, S3, and API Gateway.

---

# ✨ Features

- 🔍 Automated IAM Security Auditing
- 📊 Risk Score Calculation
- 📑 CIS AWS Benchmark Compliance Checks
- 🔐 Detect Over-Permissive IAM Policies
- 👤 Identify Inactive IAM Users
- 🔑 Detect Old Access Keys
- 🚫 Detect Users without MFA
- 🛡 Detect Root Account Security Issues
- 📂 Generate JSON & HTML Reports
- ☁ CloudTrail Event Monitoring
- ⚡ Event-Driven Architecture
- 📧 Email Alerts using SNS
- 👨‍💼 Human Approval Workflow
- 📈 CloudWatch Monitoring
- 💾 Store Findings in DynamoDB
- 📦 Archive Reports in Amazon S3

---

# 🏗 Architecture

<p align="center">
<img src="assets/architecture.png" width="100%">
</p>

---

# ⚙ Architecture Workflow

### Step 1 — Detection

Security events are detected through

- AWS CloudTrail
- AWS Config
- AWS Security Hub

CloudTrail continuously records IAM API activities while AWS Config evaluates compliance against predefined security rules.

---

### Step 2 — Event Orchestration

Detected events are forwarded to **Amazon EventBridge**, which triggers an AWS Step Functions workflow.

The Step Function coordinates the entire auditing pipeline.

---

### Step 3 — Security Analysis

The **Analyzer Lambda**

- Reads IAM configurations
- Retrieves IAM metadata
- Evaluates security posture
- Detects security findings

Example findings include:

- No MFA enabled
- Access key older than threshold
- Administrator permissions
- Wildcard policies
- Console password never used

---

### Step 4 — Risk Scoring

A dedicated Lambda calculates a security risk score.

Example:

| Finding | Score |
|----------|------:|
| MFA Disabled | +30 |
| AdminAccess | +40 |
| Old Access Key | +20 |
| Unused User | +10 |

Overall security score determines severity.

---

### Step 5 — Storage

Results are stored in

- Amazon DynamoDB (Findings)
- Amazon S3 (Reports)

DynamoDB prevents duplicate findings while S3 stores historical audit reports.

---

### Step 6 — Alerting

Critical findings trigger

Amazon SNS

which sends email notifications to administrators.

---

### Step 7 — Human Approval

High-risk remediations require administrator approval through API Gateway before execution.

This prevents accidental changes to production environments.

---

# 🛠 AWS Services Used

| Service | Purpose |
|----------|----------|
| IAM | Security Assessment |
| CloudTrail | Event Detection |
| AWS Config | Compliance Monitoring |
| EventBridge | Event Routing |
| Step Functions | Workflow Orchestration |
| Lambda | Processing Engine |
| DynamoDB | Findings Storage |
| Amazon S3 | Report Storage |
| SNS | Email Alerts |
| Secrets Manager | Secret Management |
| API Gateway | Human Approval APIs |
| CloudWatch | Monitoring & Logging |

---

# 📂 Project Structure

```text
IAM-Security-Auditor
│
├── auditor/
├── checks/
├── reports/
├── templates/
├── assets/
│     └── architecture.png
├── local_runner.py
├── requirements.txt
├── README.md
└── LICENSE
```

---

# 🔍 Security Checks

The project currently validates

- IAM Users without MFA
- Root Account MFA Status
- Root Access Key Check
- Password Policy Validation
- Old Access Keys
- Unused IAM Users
- Console Password Status
- AdministratorAccess Detection
- Wildcard IAM Policies
- IAM Inline Policies
- IAM Managed Policies
- IAM Role Trust Relationships
- IAM User Activity
- Credential Report Analysis

---

# 📊 Compliance Mapping

The findings are mapped against security best practices including:

- CIS AWS Foundations Benchmark
- AWS Security Best Practices
- IAM Least Privilege Principle

Example:

| Check | CIS Control |
|--------|-------------|
| Root MFA | 1.5 |
| No Root Keys | 1.4 |
| Password Policy | 1.8 |
| IAM Key Rotation | 1.14 |
| MFA Enabled | 1.2 |

---

# 📈 Risk Levels

| Score | Severity |
|-------:|----------|
| 0-20 | Low |
| 21-50 | Medium |
| 51-80 | High |
| 81-100 | Critical |

---

# 📄 Generated Reports

The project generates:

- JSON Reports
- HTML Reports
- Compliance Summary
- Risk Score Summary
- Finding History

Reports are automatically uploaded to Amazon S3.

---

# 🚀 Installation

Clone the repository

```bash
git clone https://github.com/yourusername/iam-security-auditor.git
```

Move into the project

```bash
cd iam-security-auditor
```

Install dependencies

```bash
pip install -r requirements.txt
```

Configure AWS Credentials

```bash
aws configure
```

Run

```bash
python local_runner.py
```

---

# 📬 Notifications

Critical findings automatically generate

- Email Alerts
- Security Reports
- Risk Notifications

using Amazon SNS.

---

# 📊 Monitoring

Amazon CloudWatch provides

- Lambda Logs
- Execution Metrics
- Error Tracking
- Workflow Monitoring

---

# 🔮 Future Enhancements

- AI-powered Risk Prioritization
- Amazon Bedrock Integration
- ChatGPT Security Recommendations
- Multi-Account AWS Organization Support
- Slack Notifications
- Microsoft Teams Integration
- Auto Remediation Engine
- Interactive Security Dashboard
- Terraform Deployment
- CloudFormation Templates
- PDF Compliance Reports

---

# 💻 Tech Stack

- Python
- Boto3
- AWS Lambda
- AWS IAM
- CloudTrail
- EventBridge
- Step Functions
- DynamoDB
- Amazon S3
- SNS
- API Gateway
- CloudWatch

---

# 👨‍💻 Author

**Shaurya**

B.Tech Cyber Security

Cloud Security | AWS | Python | DevSecOps

---

# 📜 License

This project is licensed under the MIT License.

---

<p align="center">
⭐ If you found this project useful, consider giving it a star on GitHub.
</p>