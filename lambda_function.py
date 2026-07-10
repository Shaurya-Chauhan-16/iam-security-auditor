"""
IAM Security Auditor Tool
=========================
Checks performed:
  1. Root account security
  2. MFA enforcement
  3. Stale access keys
  4. Admin / wildcard policies
  5. Inline policies
  6. Password policy
  7. Access Key Usage Analysis      [NEW]
  8. CloudTrail Correlation         [NEW]
  9. Policy Document Analysis       [NEW]
 10. Privilege Escalation Detection [NEW]
 11. IAM Role Audit                 [NEW]
 12. CIS Benchmark Mapping          [NEW]

Environment variables required:
  S3_BUCKET       - bucket name for reports
  DYNAMO_TABLE    - DynamoDB table name
  SNS_TOPIC_ARN   - SNS topic ARN for critical alerts
  CLOUDTRAIL_DAYS - (optional) days to look back in CloudTrail, default 7
"""

import boto3
import json
import datetime
import os
import uuid
from collections import defaultdict

# ─── Config ────────────────────────────────────────────────────────────────────

S3_BUCKET        = os.environ.get("S3_BUCKET", "iam-audit-reports")
DYNAMO_TABLE     = os.environ.get("DYNAMO_TABLE", "IAMAuditHistory")
SNS_TOPIC_ARN    = os.environ.get("SNS_TOPIC_ARN", "")
CLOUDTRAIL_DAYS  = int(os.environ.get("CLOUDTRAIL_DAYS", "7"))

# Privilege escalation action combinations (any one combo = finding)
# Each inner list = a set of actions that together allow privilege escalation
PRIVESC_COMBOS = [
    ["iam:CreatePolicyVersion"],
    ["iam:SetDefaultPolicyVersion"],
    ["iam:PassRole", "ec2:RunInstances"],
    ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
    ["iam:PassRole", "lambda:CreateFunction", "lambda:CreateEventSourceMapping", "dynamodb:CreateTable", "dynamodb:PutItem"],
    ["iam:CreateAccessKey"],
    ["iam:CreateLoginProfile"],
    ["iam:UpdateLoginProfile"],
    ["iam:AttachUserPolicy"],
    ["iam:AttachGroupPolicy"],
    ["iam:AttachRolePolicy"],
    ["iam:PutUserPolicy"],
    ["iam:PutGroupPolicy"],
    ["iam:PutRolePolicy"],
    ["iam:AddUserToGroup"],
    ["iam:UpdateAssumeRolePolicy"],
    ["sts:AssumeRole"],
    ["iam:PassRole", "cloudformation:CreateStack"],
    ["iam:PassRole", "glue:CreateDevEndpoint"],
    ["iam:PassRole", "sagemaker:CreateTrainingJob"],
    ["iam:PassRole", "codebuild:CreateProject"],
]

# CIS AWS Foundations Benchmark v1.4 – IAM section mappings
# Key = check function name, Value = (CIS control ID, title, level)
CIS_MAPPING = {
    "check_root_account_no_access_keys":        ("1.4",  "Ensure no root user account access key exists",                     1),
    "check_root_account_mfa":                   ("1.5",  "Ensure MFA is enabled for the root user account",                  1),
    "check_mfa_on_users":                       ("1.10", "Ensure MFA is enabled for all IAM users with console password",     1),
    "check_stale_access_keys":                  ("1.14", "Ensure access keys are rotated every 90 days or less",              1),
    "check_admin_policies":                     ("1.16", "Ensure IAM policies that allow full \"*:*\" are not attached",      1),
    "check_inline_policies":                    ("1.15", "Ensure IAM policies are attached only to groups or roles",          1),
    "check_password_policy_length":             ("1.8",  "Ensure IAM password policy requires minimum length of 14+",        1),
    "check_password_policy_reuse":              ("1.9",  "Ensure IAM password policy prevents password reuse",               1),
    "check_password_policy_expiry":             ("1.11", "Ensure IAM password policy expires passwords within 90 days",      1),
    "check_cloudtrail_no_console_login":        ("3.6",  "Ensure a log metric filter for console auth failures exists",      2),
    "check_access_key_usage_regions":           ("1.20", "Ensure that IAM Access analyzer is enabled",                       1),
    "check_privilege_escalation":               ("1.22", "Ensure IAM policies that allow privilege escalation are not used", 2),
    "check_role_trust_policies":                ("1.21", "Ensure that IAM roles do not have overly permissive trust",        2),
    "check_policy_resource_wildcard":           ("1.16", "Ensure no policy uses Resource: * with sensitive actions",         1),
}


# ─── Lambda entry point ────────────────────────────────────────────────────────

def lambda_handler(event, context):
    auditor = IAMAuditor()
    findings = auditor.run_all_checks()
    report   = auditor.build_report(findings)

    save_report_to_s3(report)
    save_to_dynamodb(report)

    critical = [f for f in findings if f["severity"] == "CRITICAL"]
    if critical:
        send_sns_alert(critical, report["audit_id"])

    print(f"Audit complete | total={report['total_findings']} "
          f"critical={report['critical']} high={report['high']} "
          f"medium={report['medium']} low={report['low']}")
    return {"statusCode": 200, "audit_id": report["audit_id"], "findings": report["total_findings"]}


# ─── Core auditor class ────────────────────────────────────────────────────────

class IAMAuditor:

    def __init__(self, role_arn=None, account_id=None, session_name="iam-security-auditor"):
        """
        role_arn:   optional ARN of a role to assume in a target account, e.g.
                    'arn:aws:iam::111122223333:role/IAMAuditorCrossAccountRole'.
                    If omitted, uses default credentials (single-account mode).
        account_id: the target account ID, used to tag findings. If role_arn is
                    given but account_id isn't, it's parsed out of the ARN.
        """
        if role_arn:
            sts = boto3.client("sts")
            creds = sts.assume_role(
                RoleArn=role_arn,
                RoleSessionName=session_name,
            )["Credentials"]
            session = boto3.Session(
                aws_access_key_id=creds["AccessKeyId"],
                aws_secret_access_key=creds["SecretAccessKey"],
                aws_session_token=creds["SessionToken"],
            )
            self.iam        = session.client("iam")
            self.cloudtrail = session.client("cloudtrail")
            self.account_id = account_id or role_arn.split(":")[4]
        else:
            self.iam         = boto3.client("iam")
            self.cloudtrail  = boto3.client("cloudtrail")
            self.account_id  = account_id or boto3.client("sts").get_caller_identity()["Account"]

        self.findings    = []
        self._users      = None   # cached once
        self._policies   = None   # cached once

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _get_users(self):
        if self._users is None:
            self._users = self.iam.list_users()["Users"]
        return self._users

    def _get_local_policies(self):
        if self._policies is None:
            self._policies = self.iam.list_policies(Scope="Local")["Policies"]
        return self._policies

    def _now_utc(self):
        return datetime.datetime.utcnow().replace(tzinfo=datetime.timezone.utc)

    def add_finding(self, check_id, resource, issue, severity, recommendation, details=None, cis=None):
        """
        severity: CRITICAL | HIGH | MEDIUM | LOW
        cis: auto-looked up from CIS_MAPPING using check_id if not passed
        """
        if cis is None:
            cis_entry = CIS_MAPPING.get(check_id)
            if cis_entry:
                cis = {"control": cis_entry[0], "title": cis_entry[1], "level": cis_entry[2]}

        finding = {
            "finding_id":      str(uuid.uuid4())[:8],
            "account_id":      self.account_id,
            "check_id":        check_id,
            "resource":        resource,
            "issue":           issue,
            "severity":        severity,
            "recommendation":  recommendation,
            "timestamp":       self._now_utc().isoformat(),
        }
        if details:
            finding["details"] = details
        if cis:
            finding["cis_benchmark"] = cis

        self.findings.append(finding)

    # ── Run all checks ─────────────────────────────────────────────────────────

    def run_all_checks(self):
        print("[ 1/12] Root account security")
        self.check_root_account_no_access_keys()
        self.check_root_account_mfa()

        print("[ 2/12] MFA on users")
        self.check_mfa_on_users()

        print("[ 3/12] Stale access keys")
        self.check_stale_access_keys()

        print("[ 4/12] Admin / wildcard policies")
        self.check_admin_policies()

        print("[ 5/12] Inline policies")
        self.check_inline_policies()

        print("[ 6/12] Password policy")
        self.check_password_policy_length()
        self.check_password_policy_reuse()
        self.check_password_policy_expiry()

        print("[ 7/12] Access key usage analysis")
        self.check_access_key_usage_regions()

        print("[ 8/12] CloudTrail correlation")
        self.check_cloudtrail_root_logins()
        self.check_cloudtrail_no_console_login()
        self.check_cloudtrail_key_events()

        print("[ 9/12] Policy document analysis")
        self.check_policy_resource_wildcard()
        self.check_policy_notaction()
        self.check_policy_condition_missing()

        print("[10/12] Privilege escalation detection")
        self.check_privilege_escalation()

        print("[11/12] IAM role audit")
        self.check_role_trust_policies()
        self.check_unused_roles()
        self.check_roles_with_admin()

        print("[12/12] CIS Benchmark — summary already mapped inline")

        return self.findings

    # ══════════════════════════════════════════════════════════════════════════
    # MODULE 1 — Root Account Security
    # ══════════════════════════════════════════════════════════════════════════

    def check_root_account_no_access_keys(self):
        summary = self.iam.get_account_summary()["SummaryMap"]
        if summary.get("AccountAccessKeysPresent", 0) > 0:
            self.add_finding(
                check_id="check_root_account_no_access_keys",
                resource="root",
                issue="Root account has active access keys",
                severity="CRITICAL",
                recommendation=(
                    "Delete root access keys immediately. "
                    "Use IAM users or roles for all programmatic access."
                ),
            )

    def check_root_account_mfa(self):
        summary = self.iam.get_account_summary()["SummaryMap"]
        if summary.get("AccountMFAEnabled", 0) == 0:
            self.add_finding(
                check_id="check_root_account_mfa",
                resource="root",
                issue="MFA is not enabled on the root account",
                severity="CRITICAL",
                recommendation="Enable a hardware or virtual MFA device on the root account.",
            )

    # ══════════════════════════════════════════════════════════════════════════
    # MODULE 2 — MFA Enforcement
    # ══════════════════════════════════════════════════════════════════════════

    def check_mfa_on_users(self):
        for user in self._get_users():
            # Only check users that have a console password (login profile)
            try:
                self.iam.get_login_profile(UserName=user["UserName"])
            except self.iam.exceptions.NoSuchEntityException:
                continue  # no console access — skip

            mfa_devices = self.iam.list_mfa_devices(UserName=user["UserName"])["MFADevices"]
            if not mfa_devices:
                self.add_finding(
                    check_id="check_mfa_on_users",
                    resource=f"user/{user['UserName']}",
                    issue="Console user has no MFA device",
                    severity="HIGH",
                    recommendation=f"Enforce MFA for {user['UserName']} via an IAM policy or AWS SSO.",
                )

    # ══════════════════════════════════════════════════════════════════════════
    # MODULE 3 — Stale Access Keys
    # ══════════════════════════════════════════════════════════════════════════

    def check_stale_access_keys(self):
        now = self._now_utc()
        for user in self._get_users():
            keys = self.iam.list_access_keys(UserName=user["UserName"])["AccessKeyMetadata"]
            for key in keys:
                if key["Status"] != "Active":
                    continue
                last_used_resp = self.iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])
                last_used_date = last_used_resp["AccessKeyLastUsed"].get("LastUsedDate")

                if last_used_date:
                    age_days = (now - last_used_date).days
                    if age_days > 90:
                        self.add_finding(
                            check_id="check_stale_access_keys",
                            resource=f"user/{user['UserName']}",
                            issue=f"Access key unused for {age_days} days",
                            severity="HIGH",
                            recommendation="Deactivate or delete keys unused for more than 90 days.",
                            details={"key_id_prefix": key["AccessKeyId"][:8], "unused_days": age_days},
                        )
                else:
                    # Key created but never used
                    created = key["CreateDate"]
                    age_days = (now - created).days
                    if age_days > 90:
                        self.add_finding(
                            check_id="check_stale_access_keys",
                            resource=f"user/{user['UserName']}",
                            issue=f"Access key created {age_days} days ago and never used",
                            severity="MEDIUM",
                            recommendation="Delete access keys that have never been used.",
                            details={"key_id_prefix": key["AccessKeyId"][:8], "created_days_ago": age_days},
                        )

    # ══════════════════════════════════════════════════════════════════════════
    # MODULE 4 — Admin / Wildcard Policies
    # ══════════════════════════════════════════════════════════════════════════

    def check_admin_policies(self):
        for policy in self._get_local_policies():
            doc = self._get_policy_document(policy)
            for stmt in doc.get("Statement", []):
                if stmt.get("Effect") != "Allow":
                    continue
                actions = self._as_list(stmt.get("Action", []))
                if "*" in actions:
                    self.add_finding(
                        check_id="check_admin_policies",
                        resource=f"policy/{policy['PolicyName']}",
                        issue="Policy grants all actions (*)",
                        severity="CRITICAL",
                        recommendation=(
                            "Replace Action: '*' with the specific actions the policy needs. "
                            "Follow the principle of least privilege."
                        ),
                        details={"policy_arn": policy["Arn"]},
                    )
                    break  # one finding per policy is enough

    # ══════════════════════════════════════════════════════════════════════════
    # MODULE 5 — Inline Policies
    # ══════════════════════════════════════════════════════════════════════════

    def check_inline_policies(self):
        for user in self._get_users():
            inline = self.iam.list_user_policies(UserName=user["UserName"])["PolicyNames"]
            if inline:
                self.add_finding(
                    check_id="check_inline_policies",
                    resource=f"user/{user['UserName']}",
                    issue=f"User has {len(inline)} inline policy/policies: {', '.join(inline)}",
                    severity="MEDIUM",
                    recommendation=(
                        "Convert inline policies to managed policies. "
                        "Inline policies are harder to audit and reuse."
                    ),
                )

    # ══════════════════════════════════════════════════════════════════════════
    # MODULE 6 — Password Policy
    # ══════════════════════════════════════════════════════════════════════════

    def _get_password_policy(self):
        try:
            return self.iam.get_account_password_policy()["PasswordPolicy"]
        except self.iam.exceptions.NoSuchEntityException:
            return None

    def check_password_policy_length(self):
        policy = self._get_password_policy()
        if policy is None:
            self.add_finding(
                check_id="check_password_policy_length",
                resource="account/password-policy",
                issue="No IAM password policy is configured",
                severity="HIGH",
                recommendation="Configure an account-wide password policy with at least 14 characters.",
            )
            return
        length = policy.get("MinimumPasswordLength", 0)
        if length < 14:
            self.add_finding(
                check_id="check_password_policy_length",
                resource="account/password-policy",
                issue=f"Minimum password length is {length} (CIS requires 14+)",
                severity="MEDIUM",
                recommendation="Set MinimumPasswordLength to 14 in the account password policy.",
            )

    def check_password_policy_reuse(self):
        policy = self._get_password_policy()
        if policy is None:
            return
        reuse = policy.get("PasswordReusePrevention", 0)
        if reuse < 24:
            self.add_finding(
                check_id="check_password_policy_reuse",
                resource="account/password-policy",
                issue=f"Password reuse prevention set to {reuse} (CIS requires 24)",
                severity="MEDIUM",
                recommendation="Set PasswordReusePrevention to 24.",
            )

    def check_password_policy_expiry(self):
        policy = self._get_password_policy()
        if policy is None:
            return
        max_age = policy.get("MaxPasswordAge")
        if not max_age or max_age > 90:
            self.add_finding(
                check_id="check_password_policy_expiry",
                resource="account/password-policy",
                issue=f"Password max age is {'not set' if not max_age else max_age + ' days'} (CIS requires ≤90)",
                severity="LOW",
                recommendation="Set MaxPasswordAge to 90 days.",
            )

    # ══════════════════════════════════════════════════════════════════════════
    # MODULE 7 — Access Key Usage Analysis  [NEW]
    # ══════════════════════════════════════════════════════════════════════════

    def check_access_key_usage_regions(self):
        """
        Detects access keys being used from multiple or unexpected AWS regions.
        An access key used across many regions can signal credential theft.
        """
        for user in self._get_users():
            keys = self.iam.list_access_keys(UserName=user["UserName"])["AccessKeyMetadata"]
            for key in keys:
                if key["Status"] != "Active":
                    continue
                last_used_resp = self.iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])
                last_used      = last_used_resp["AccessKeyLastUsed"]
                region         = last_used.get("Region", "N/A")
                service        = last_used.get("ServiceName", "N/A")

                # Flag if key was used from a non-standard global region
                # (in real use you'd compare to an allowlist from your org)
                if region not in ("N/A", "us-east-1", "ap-south-1", "eu-west-1", "us-west-2"):
                    self.add_finding(
                        check_id="check_access_key_usage_regions",
                        resource=f"user/{user['UserName']}",
                        issue=f"Access key last used from unexpected region: {region}",
                        severity="MEDIUM",
                        recommendation=(
                            "Verify that access from this region is expected. "
                            "Add a Condition in the policy to restrict key usage to approved regions."
                        ),
                        details={
                            "key_id_prefix": key["AccessKeyId"][:8],
                            "region": region,
                            "last_service": service,
                        },
                    )

    # ══════════════════════════════════════════════════════════════════════════
    # MODULE 8 — CloudTrail Correlation  [NEW]
    # ══════════════════════════════════════════════════════════════════════════

    def _lookup_events(self, attribute_key, attribute_value, start_time):
        """Helper: returns CloudTrail events for a given attribute."""
        paginator = self.cloudtrail.get_paginator("lookup_events")
        events = []
        for page in paginator.paginate(
            LookupAttributes=[{"AttributeKey": attribute_key, "AttributeValue": attribute_value}],
            StartTime=start_time,
            EndTime=self._now_utc(),
        ):
            events.extend(page.get("Events", []))
        return events

    def check_cloudtrail_root_logins(self):
        """Flag any root account console logins in the last N days."""
        start = self._now_utc() - datetime.timedelta(days=CLOUDTRAIL_DAYS)
        events = self._lookup_events("Username", "root", start)
        console_logins = [
            e for e in events if e.get("EventName") == "ConsoleLogin"
        ]
        if console_logins:
            self.add_finding(
                check_id="check_cloudtrail_root_logins",
                resource="root",
                issue=f"Root account console login detected {len(console_logins)} time(s) in the last {CLOUDTRAIL_DAYS} days",
                severity="CRITICAL",
                recommendation=(
                    "Root account should never be used for day-to-day operations. "
                    "Use IAM users or roles. Enable an alert for all root logins."
                ),
                details={"login_count": len(console_logins), "lookback_days": CLOUDTRAIL_DAYS},
            )

    def check_cloudtrail_no_console_login(self):
        """
        Detect IAM users with console access who have not logged in for 45+ days.
        Uses CloudTrail ConsoleLogin events as the source of truth.
        """
        start = self._now_utc() - datetime.timedelta(days=45)
        for user in self._get_users():
            try:
                self.iam.get_login_profile(UserName=user["UserName"])
            except self.iam.exceptions.NoSuchEntityException:
                continue  # no console access

            events = self._lookup_events("Username", user["UserName"], start)
            logins = [e for e in events if e.get("EventName") == "ConsoleLogin"]
            if not logins:
                self.add_finding(
                    check_id="check_cloudtrail_no_console_login",
                    resource=f"user/{user['UserName']}",
                    issue=f"No console login in the last 45 days despite having console access",
                    severity="MEDIUM",
                    recommendation=(
                        "Disable or remove console access for inactive users. "
                        "Consider using AWS SSO with session-based access instead."
                    ),
                    details={"lookback_days": 45},
                )

    def check_cloudtrail_key_events(self):
        """
        Detect high-risk IAM events in CloudTrail:
        - CreateUser, AttachUserPolicy, CreateAccessKey in a short window
          (could indicate persistence after a breach)
        """
        start        = self._now_utc() - datetime.timedelta(days=CLOUDTRAIL_DAYS)
        risky_events = [
            "CreateUser", "AttachUserPolicy", "CreateAccessKey",
            "DeleteTrail", "StopLogging", "DeleteLogGroup",
        ]
        for event_name in risky_events:
            events = self._lookup_events("EventName", event_name, start)
            if events:
                self.add_finding(
                    check_id="check_cloudtrail_key_events",
                    resource="cloudtrail/account",
                    issue=f"High-risk CloudTrail event detected: {event_name} ({len(events)} occurrence(s) in {CLOUDTRAIL_DAYS} days)",
                    severity="HIGH" if event_name in ("DeleteTrail", "StopLogging") else "MEDIUM",
                    recommendation=(
                        f"Review CloudTrail for {event_name} events. "
                        "Ensure these were authorised and expected."
                    ),
                    details={"event_name": event_name, "count": len(events), "lookback_days": CLOUDTRAIL_DAYS},
                )

    # ══════════════════════════════════════════════════════════════════════════
    # MODULE 9 — Policy Document Analysis  [NEW]
    # ══════════════════════════════════════════════════════════════════════════

    def check_policy_resource_wildcard(self):
        """
        Flag policies where sensitive actions are paired with Resource: '*'.
        Example: 's3:DeleteBucket' on '*' is far more dangerous than on a specific ARN.
        """
        sensitive_actions = {
            "s3:DeleteBucket", "s3:DeleteObject", "ec2:TerminateInstances",
            "iam:DeleteUser", "iam:DeleteRole", "kms:ScheduleKeyDeletion",
            "rds:DeleteDBInstance", "lambda:DeleteFunction", "dynamodb:DeleteTable",
        }
        for policy in self._get_local_policies():
            doc = self._get_policy_document(policy)
            for stmt in doc.get("Statement", []):
                if stmt.get("Effect") != "Allow":
                    continue
                resources = self._as_list(stmt.get("Resource", []))
                if "*" not in resources:
                    continue
                actions = {a.lower() for a in self._as_list(stmt.get("Action", []))}
                matched = [a for a in sensitive_actions if a.lower() in actions]
                if matched:
                    self.add_finding(
                        check_id="check_policy_resource_wildcard",
                        resource=f"policy/{policy['PolicyName']}",
                        issue=f"Sensitive actions allowed on Resource '*': {', '.join(matched)}",
                        severity="HIGH",
                        recommendation=(
                            "Restrict Resource to specific ARNs instead of '*' "
                            "for destructive or sensitive actions."
                        ),
                        details={"policy_arn": policy["Arn"], "matched_actions": matched},
                    )

    def check_policy_notaction(self):
        """
        Flag use of NotAction in policies.
        NotAction with Effect: Allow means 'allow everything EXCEPT these actions' —
        almost always broader than intended.
        """
        for policy in self._get_local_policies():
            doc = self._get_policy_document(policy)
            for stmt in doc.get("Statement", []):
                if "NotAction" in stmt and stmt.get("Effect") == "Allow":
                    self.add_finding(
                        check_id="check_policy_notaction",
                        resource=f"policy/{policy['PolicyName']}",
                        issue="Policy uses NotAction with Effect: Allow (grants all actions except listed ones)",
                        severity="HIGH",
                        recommendation=(
                            "Replace NotAction + Allow with explicit Action + Allow on specific services. "
                            "NotAction is easy to misuse and grants far more than intended."
                        ),
                        details={"policy_arn": policy["Arn"]},
                    )

    def check_policy_condition_missing(self):
        """
        Flag policies with sts:AssumeRole or console login that have no Condition block.
        A Condition (e.g., MFA required, IP restrict) significantly reduces blast radius.
        """
        sensitive_checks = {"sts:assumerole", "iam:createloginprofile", "iam:updateloginprofile"}
        for policy in self._get_local_policies():
            doc = self._get_policy_document(policy)
            for stmt in doc.get("Statement", []):
                if stmt.get("Effect") != "Allow":
                    continue
                if "Condition" in stmt:
                    continue  # already has a condition — good
                actions = {a.lower() for a in self._as_list(stmt.get("Action", []))}
                matched = sensitive_checks & actions
                if matched:
                    self.add_finding(
                        check_id="check_policy_condition_missing",
                        resource=f"policy/{policy['PolicyName']}",
                        issue=f"Sensitive action(s) {matched} allowed with no Condition block",
                        severity="MEDIUM",
                        recommendation=(
                            "Add a Condition block to require MFA (aws:MultiFactorAuthPresent: true) "
                            "or restrict by source IP / VPC for sensitive actions."
                        ),
                        details={"policy_arn": policy["Arn"], "actions": list(matched)},
                    )

    # ══════════════════════════════════════════════════════════════════════════
    # MODULE 10 — Privilege Escalation Detection  [NEW]
    # ══════════════════════════════════════════════════════════════════════════

    def check_privilege_escalation(self):
        """
        For each user and role, collect all effective IAM actions and check
        whether they match any known privilege escalation combo.
        """
        # Check users
        for user in self._get_users():
            effective_actions = self._get_effective_actions_for_user(user["UserName"])
            self._flag_privesc(f"user/{user['UserName']}", effective_actions)

        # Check roles
        roles = self.iam.list_roles()["Roles"]
        for role in roles:
            effective_actions = self._get_effective_actions_for_role(role["RoleName"])
            self._flag_privesc(f"role/{role['RoleName']}", effective_actions)

    def _flag_privesc(self, resource, effective_actions):
        effective_lower = {a.lower() for a in effective_actions}
        for combo in PRIVESC_COMBOS:
            combo_lower = {a.lower() for a in combo}
            if combo_lower.issubset(effective_lower):
                self.add_finding(
                    check_id="check_privilege_escalation",
                    resource=resource,
                    issue=f"Privilege escalation path detected via: {', '.join(combo)}",
                    severity="CRITICAL",
                    recommendation=(
                        "Remove the combination of permissions that enables privilege escalation. "
                        "Follow least privilege — grant only the exact actions needed."
                    ),
                    details={"escalation_combo": combo},
                )
                break  # one finding per entity is enough

    def _get_effective_actions_for_user(self, username):
        actions = set()
        # Inline policies
        inline_names = self.iam.list_user_policies(UserName=username)["PolicyNames"]
        for name in inline_names:
            doc = self.iam.get_user_policy(UserName=username, PolicyName=name)["PolicyDocument"]
            actions |= self._extract_allow_actions(doc)
        # Attached managed policies
        attached = self.iam.list_attached_user_policies(UserName=username)["AttachedPolicies"]
        for p in attached:
            actions |= self._get_managed_policy_actions(p["PolicyArn"])
        # Group policies
        groups = self.iam.list_groups_for_user(UserName=username)["Groups"]
        for group in groups:
            group_inline = self.iam.list_group_policies(GroupName=group["GroupName"])["PolicyNames"]
            for name in group_inline:
                doc = self.iam.get_group_policy(GroupName=group["GroupName"], PolicyName=name)["PolicyDocument"]
                actions |= self._extract_allow_actions(doc)
            group_attached = self.iam.list_attached_group_policies(GroupName=group["GroupName"])["AttachedPolicies"]
            for p in group_attached:
                actions |= self._get_managed_policy_actions(p["PolicyArn"])
        return actions

    def _get_effective_actions_for_role(self, role_name):
        actions = set()
        inline_names = self.iam.list_role_policies(RoleName=role_name)["PolicyNames"]
        for name in inline_names:
            doc = self.iam.get_role_policy(RoleName=role_name, PolicyName=name)["PolicyDocument"]
            actions |= self._extract_allow_actions(doc)
        attached = self.iam.list_attached_role_policies(RoleName=role_name)["AttachedPolicies"]
        for p in attached:
            actions |= self._get_managed_policy_actions(p["PolicyArn"])
        return actions

    def _get_managed_policy_actions(self, policy_arn):
        try:
            policy  = self.iam.get_policy(PolicyArn=policy_arn)["Policy"]
            version = policy["DefaultVersionId"]
            doc     = self.iam.get_policy_version(PolicyArn=policy_arn, VersionId=version)["PolicyVersion"]["Document"]
            return self._extract_allow_actions(doc)
        except Exception:
            return set()

    def _extract_allow_actions(self, policy_doc):
        actions = set()
        for stmt in policy_doc.get("Statement", []):
            if stmt.get("Effect") != "Allow":
                continue
            for a in self._as_list(stmt.get("Action", [])):
                actions.add(a)
        return actions

    # ══════════════════════════════════════════════════════════════════════════
    # MODULE 11 — IAM Role Audit  [NEW]
    # ══════════════════════════════════════════════════════════════════════════

    def check_role_trust_policies(self):
        """
        Flag roles whose trust policy allows:
        - Principal: '*'       (any entity can assume the role)
        - No Condition block   (no MFA, no external-ID, no source-account requirement)
        """
        roles = self.iam.list_roles()["Roles"]
        for role in roles:
            trust = role["AssumeRolePolicyDocument"]
            for stmt in trust.get("Statement", []):
                if stmt.get("Effect") != "Allow":
                    continue
                principal = stmt.get("Principal", {})
                principals = []
                if isinstance(principal, str):
                    principals = [principal]
                elif isinstance(principal, dict):
                    for v in principal.values():
                        principals.extend(self._as_list(v))

                if "*" in principals:
                    self.add_finding(
                        check_id="check_role_trust_policies",
                        resource=f"role/{role['RoleName']}",
                        issue="Role trust policy allows any principal (*) to assume it",
                        severity="CRITICAL",
                        recommendation=(
                            "Restrict the Principal to specific AWS accounts, services, or ARNs. "
                            "Never use Principal: '*' in a role trust policy."
                        ),
                    )
                elif "Condition" not in stmt:
                    # Cross-account role with no condition is risky
                    has_cross_account = any(
                        ":root" in p or ("aws" in p.lower() and ":" in p)
                        for p in principals
                        if isinstance(p, str)
                    )
                    if has_cross_account:
                        self.add_finding(
                            check_id="check_role_trust_policies",
                            resource=f"role/{role['RoleName']}",
                            issue="Cross-account role trust has no Condition block (no ExternalId or MFA required)",
                            severity="HIGH",
                            recommendation=(
                                "Add a Condition requiring sts:ExternalId to prevent confused deputy attacks, "
                                "or restrict to specific role ARNs."
                            ),
                            details={"principals": principals[:5]},
                        )

    def check_unused_roles(self):
        """Flag roles that have not been used in 90+ days."""
        roles = self.iam.list_roles()["Roles"]
        now   = self._now_utc()
        for role in roles:
            try:
                detail = self.iam.get_role(RoleName=role["RoleName"])["Role"]
                last_used = detail.get("RoleLastUsed", {}).get("LastUsedDate")
                if last_used:
                    age_days = (now - last_used).days
                    if age_days > 90:
                        self.add_finding(
                            check_id="check_unused_roles",
                            resource=f"role/{role['RoleName']}",
                            issue=f"Role has not been used for {age_days} days",
                            severity="LOW",
                            recommendation=(
                                "Delete or disable roles that are no longer in use "
                                "to reduce the attack surface."
                            ),
                            details={"unused_days": age_days},
                        )
                else:
                    # Never used — check creation date
                    created_days = (now - role["CreateDate"]).days
                    if created_days > 90:
                        self.add_finding(
                            check_id="check_unused_roles",
                            resource=f"role/{role['RoleName']}",
                            issue=f"Role has never been used (created {created_days} days ago)",
                            severity="LOW",
                            recommendation="Delete roles that were never used.",
                            details={"created_days_ago": created_days},
                        )
            except Exception:
                continue

    def check_roles_with_admin(self):
        """Flag roles that have AdministratorAccess or equivalent attached."""
        admin_arns = {
            "arn:aws:iam::aws:policy/AdministratorAccess",
            "arn:aws:iam::aws:policy/PowerUserAccess",
        }
        roles = self.iam.list_roles()["Roles"]
        for role in roles:
            attached = self.iam.list_attached_role_policies(RoleName=role["RoleName"])["AttachedPolicies"]
            for p in attached:
                if p["PolicyArn"] in admin_arns:
                    self.add_finding(
                        check_id="check_roles_with_admin",
                        resource=f"role/{role['RoleName']}",
                        issue=f"Role has {p['PolicyName']} attached",
                        severity="HIGH",
                        recommendation=(
                            "Replace broad managed policies with a custom policy granting "
                            "only the specific actions this role needs."
                        ),
                        details={"policy_arn": p["PolicyArn"]},
                    )

    # ══════════════════════════════════════════════════════════════════════════
    # MODULE 12 — CIS Benchmark Mapping  [NEW]
    # Findings already carry cis_benchmark via add_finding.
    # This method generates a separate CIS compliance summary in the report.
    # ══════════════════════════════════════════════════════════════════════════

    def build_cis_summary(self, findings):
        """
        Returns a list of CIS controls with pass/fail status.
        A control PASSES if no finding references it.
        """
        failed_controls = {
            f["cis_benchmark"]["control"]
            for f in findings
            if "cis_benchmark" in f
        }

        summary = []
        seen = set()
        for check_id, (control, title, level) in CIS_MAPPING.items():
            if control in seen:
                continue
            seen.add(control)
            summary.append({
                "control":  control,
                "title":    title,
                "level":    level,
                "status":   "FAIL" if control in failed_controls else "PASS",
            })

        summary.sort(key=lambda x: x["control"])
        return summary

    # ── Report builder ─────────────────────────────────────────────────────────

    def build_report(self, findings):
        return {
            "audit_id":       str(uuid.uuid4()),
            "account_id":     self.account_id,
            "timestamp":      self._now_utc().isoformat(),
            "total_findings": len(findings),
            "critical":       sum(1 for f in findings if f["severity"] == "CRITICAL"),
            "high":           sum(1 for f in findings if f["severity"] == "HIGH"),
            "medium":         sum(1 for f in findings if f["severity"] == "MEDIUM"),
            "low":            sum(1 for f in findings if f["severity"] == "LOW"),
            "findings":       findings,
            "cis_benchmark_summary": self.build_cis_summary(findings),
        }

    # ── Private utilities ──────────────────────────────────────────────────────

    def _get_policy_document(self, policy):
        version = self.iam.get_policy_version(
            PolicyArn=policy["Arn"],
            VersionId=policy["DefaultVersionId"],
        )["PolicyVersion"]["Document"]
        return version

    @staticmethod
    def _as_list(value):
        """Ensure a value is always a list (IAM APIs return str or list)."""
        if isinstance(value, list):
            return value
        return [value]



# ─── HTML report builder ───────────────────────────────────────────────────────

_SEVERITY_COLORS_HTML = {"CRITICAL": "#dc2626", "HIGH": "#ea580c", "MEDIUM": "#ca8a04", "LOW": "#6b7280"}
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def build_html_report(report):
    """
    Renders a single self-contained HTML file summarising an audit report.
    Handles both single-account and multi-account reports (multi-account
    reports carry 'account_id' on each finding and an 'accounts' key at top level).
    """
    findings = sorted(report["findings"], key=lambda f: _SEVERITY_ORDER.get(f["severity"], 99))
    is_multi = "accounts" in report

    def esc(s):
        return (str(s).replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace('"', "&quot;"))

    rows = []
    for f in findings:
        color = _SEVERITY_COLORS_HTML.get(f["severity"], "#333")
        cis = f.get("cis_benchmark", {})
        cis_str = f"CIS {esc(cis.get('control',''))} (L{esc(cis.get('level',''))})" if cis else "—"
        account_cell = f'<td>{esc(f.get("account_id", "—"))}</td>' if is_multi else ""
        details = esc(json.dumps(f.get("details", {}))) if f.get("details") else "—"
        rows.append(
            f'<tr><td><span class="badge" style="background:{color}">{esc(f["severity"])}</span></td>'
            f'{account_cell}<td>{esc(f["resource"])}</td><td>{esc(f["issue"])}</td>'
            f'<td>{esc(f["recommendation"])}</td><td>{cis_str}</td>'
            f'<td class="details">{details}</td></tr>'
        )

    account_header = "<th>Account</th>" if is_multi else ""

    cis_rows = []
    for c in report.get("cis_benchmark_summary", []):
        status_color = "#16a34a" if c["status"] == "PASS" else "#dc2626"
        cis_rows.append(
            f'<tr><td><span class="badge" style="background:{status_color}">{esc(c["status"])}</span></td>'
            f'<td>CIS {esc(c["control"])} (L{esc(c["level"])})</td><td>{esc(c["title"])}</td></tr>'
        )

    accounts_summary = ""
    if is_multi:
        acct_rows = "".join(
            f'<tr><td>{esc(a["account_id"])}</td><td>{esc(a.get("account_alias","—"))}</td>'
            f'<td>{a["critical"]}</td><td>{a["high"]}</td><td>{a["medium"]}</td><td>{a["low"]}</td>'
            f'<td>{"FAILED: " + esc(a["error"]) if a.get("error") else "OK"}</td></tr>'
            for a in report["accounts"]
        )
        accounts_summary = (
            '<h2>Accounts Scanned</h2><table><thead><tr><th>Account ID</th><th>Alias</th>'
            '<th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Status</th></tr></thead>'
            f'<tbody>{acct_rows}</tbody></table>'
        )

    style = (
        "body{font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;background:#f8fafc;"
        "color:#1e293b;margin:0;padding:32px}.container{max-width:1200px;margin:0 auto}"
        "h1{font-size:22px;margin-bottom:4px}.meta{color:#64748b;font-size:13px;margin-bottom:24px}"
        ".summary{display:flex;gap:16px;margin-bottom:32px}"
        ".card{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:16px 20px;flex:1;text-align:center}"
        ".card .num{font-size:28px;font-weight:700}.card .label{font-size:12px;color:#64748b;"
        "text-transform:uppercase;letter-spacing:.05em}"
        "table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e8f0;"
        "border-radius:8px;overflow:hidden;margin-bottom:32px;font-size:13px}"
        "th{background:#f1f5f9;text-align:left;padding:10px 12px;font-size:11px;text-transform:uppercase;"
        "letter-spacing:.04em;color:#475569}td{padding:10px 12px;border-top:1px solid #f1f5f9;vertical-align:top}"
        "td.details{font-family:monospace;font-size:11px;color:#64748b;max-width:220px;word-break:break-all}"
        ".badge{color:#fff;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600;white-space:nowrap}"
        "h2{font-size:16px;margin:24px 0 12px}"
    )

    html = (
        '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">'
        f'<title>IAM Security Audit Report — {esc(report["audit_id"][:8])}</title>'
        f'<style>{style}</style></head><body><div class="container">'
        '<h1>IAM Security Audit Report</h1>'
        f'<div class="meta">Audit ID: {esc(report["audit_id"])} &nbsp;|&nbsp; Generated: {esc(report["timestamp"])}</div>'
        '<div class="summary">'
        f'<div class="card"><div class="num" style="color:#dc2626">{report["critical"]}</div><div class="label">Critical</div></div>'
        f'<div class="card"><div class="num" style="color:#ea580c">{report["high"]}</div><div class="label">High</div></div>'
        f'<div class="card"><div class="num" style="color:#ca8a04">{report["medium"]}</div><div class="label">Medium</div></div>'
        f'<div class="card"><div class="num" style="color:#6b7280">{report["low"]}</div><div class="label">Low</div></div>'
        f'<div class="card"><div class="num">{report["total_findings"]}</div><div class="label">Total</div></div>'
        '</div>'
        f'{accounts_summary}'
        '<h2>CIS AWS Foundations Benchmark</h2>'
        '<table><thead><tr><th>Status</th><th>Control</th><th>Title</th></tr></thead>'
        f'<tbody>{"".join(cis_rows)}</tbody></table>'
        f'<h2>Findings ({len(findings)})</h2>'
        f'<table><thead><tr><th>Severity</th>{account_header}<th>Resource</th><th>Issue</th>'
        '<th>Recommendation</th><th>CIS</th><th>Details</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table>'
        '</div></body></html>'
    )
    return html


# ─── Persistence helpers ───────────────────────────────────────────────────────

def save_report_to_s3(report):
    s3       = boto3.client("s3")
    date_str = report["timestamp"][:10]
    key      = f"reports/{date_str}/audit-{report['audit_id'][:8]}.json"
    s3.put_object(
        Bucket=S3_BUCKET,
        Key=key,
        Body=json.dumps(report, indent=2, default=str),
        ContentType="application/json",
    )
    print(f"Report saved → s3://{S3_BUCKET}/{key}")


def save_html_report_to_s3(report):
    s3       = boto3.client("s3")
    date_str = report["timestamp"][:10]
    key      = f"reports/{date_str}/audit-{report['audit_id'][:8]}.html"
    s3.put_object(
        Bucket=S3_BUCKET,
        Key=key,
        Body=build_html_report(report),
        ContentType="text/html",
    )
    print(f"HTML report saved → s3://{S3_BUCKET}/{key}")


def save_to_dynamodb(report):
    dynamo = boto3.resource("dynamodb")
    table  = dynamo.Table(DYNAMO_TABLE)
    table.put_item(Item={
        "audit_id":       report["audit_id"],
        "timestamp":      report["timestamp"],
        "total_findings": report["total_findings"],
        "critical":       report["critical"],
        "high":           report["high"],
        "medium":         report["medium"],
        "low":            report["low"],
    })


def send_sns_alert(critical_findings, audit_id):
    sns     = boto3.client("sns")
    lines   = [f"IAM Security Audit — {len(critical_findings)} CRITICAL finding(s)  |  Audit ID: {audit_id[:8]}\n"]
    for f in critical_findings:
        cis = f.get("cis_benchmark", {})
        cis_label = f"  [CIS {cis['control']}]" if cis else ""
        lines.append(f"• {f['resource']}{cis_label}\n  {f['issue']}\n  → {f['recommendation']}\n")
    sns.publish(
        TopicArn=SNS_TOPIC_ARN,
        Subject=f"IAM Audit Alert: {len(critical_findings)} Critical Findings",
        Message="\n".join(lines),
    )

# ─── Multi-account orchestrator ────────────────────────────────────────────────

def run_multi_account_audit(accounts, base_session_name="iam-security-auditor"):
    """
    accounts: list of dicts, each either:
        {"account_id": "111122223333", "role_arn": "arn:aws:iam::111122223333:role/IAMAuditorCrossAccountRole", "alias": "prod"}
      or, for the account you're already running in (no assume-role needed):
        {"account_id": "999900001111", "role_arn": None, "alias": "management"}

    Returns a single aggregated report:
      {
        "audit_id": ...,
        "timestamp": ...,
        "total_findings": <sum across all accounts>,
        "critical"/"high"/"medium"/"low": <sums>,
        "findings": [ ... every finding from every account, each tagged account_id ... ],
        "cis_benchmark_summary": <merged CIS pass/fail — FAILs if ANY account fails that control>,
        "accounts": [ {"account_id", "account_alias", "critical", "high", "medium", "low", "error"} , ... ]
      }
    One account failing (bad role, no permissions, etc.) does not abort the others —
    it's recorded with an 'error' field and skipped.
    """
    all_findings   = []
    account_summaries = []

    for acct in accounts:
        account_id = acct["account_id"]
        role_arn   = acct.get("role_arn")
        alias      = acct.get("alias", account_id)

        try:
            auditor  = IAMAuditor(role_arn=role_arn, account_id=account_id,
                                   session_name=base_session_name)
            findings = auditor.run_all_checks()
            all_findings.extend(findings)

            account_summaries.append({
                "account_id":    account_id,
                "account_alias": alias,
                "critical": sum(1 for f in findings if f["severity"] == "CRITICAL"),
                "high":     sum(1 for f in findings if f["severity"] == "HIGH"),
                "medium":   sum(1 for f in findings if f["severity"] == "MEDIUM"),
                "low":      sum(1 for f in findings if f["severity"] == "LOW"),
                "error":    None,
            })
            print(f"[{account_id}] scan complete — {len(findings)} findings")

        except Exception as e:
            # Don't let one bad account (wrong role ARN, missing trust policy,
            # insufficient permissions) kill the whole multi-account run.
            account_summaries.append({
                "account_id": account_id, "account_alias": alias,
                "critical": 0, "high": 0, "medium": 0, "low": 0,
                "error": str(e),
            })
            print(f"[{account_id}] scan FAILED — {e}")

    # Merge CIS summaries: a control is FAIL if it failed in ANY account.
    merged_cis = {}
    for check_id, (control, title, level) in CIS_MAPPING.items():
        if control not in merged_cis:
            merged_cis[control] = {"control": control, "title": title, "level": level, "status": "PASS"}
    failed_controls = {f["cis_benchmark"]["control"] for f in all_findings if "cis_benchmark" in f}
    for control in failed_controls:
        if control in merged_cis:
            merged_cis[control]["status"] = "FAIL"
    cis_summary = sorted(merged_cis.values(), key=lambda x: x["control"])

    report = {
        "audit_id":       str(uuid.uuid4()),
        "timestamp":      datetime.datetime.utcnow().replace(tzinfo=datetime.timezone.utc).isoformat(),
        "total_findings": len(all_findings),
        "critical":       sum(1 for f in all_findings if f["severity"] == "CRITICAL"),
        "high":           sum(1 for f in all_findings if f["severity"] == "HIGH"),
        "medium":         sum(1 for f in all_findings if f["severity"] == "MEDIUM"),
        "low":            sum(1 for f in all_findings if f["severity"] == "LOW"),
        "findings":       all_findings,
        "cis_benchmark_summary": cis_summary,
        "accounts":       account_summaries,
    }
    return report
