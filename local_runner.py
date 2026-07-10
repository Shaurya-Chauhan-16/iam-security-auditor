"""
local_runner.py
---------------
Run the full IAM audit locally from your terminal.
Uses your local AWS credentials (~/.aws/credentials or env vars) by default,
or a multi-account config file for scanning across accounts via assume-role.

Usage:
    python local_runner.py                        # run all checks, print to terminal
    python local_runner.py --output report.json   # also save JSON to disk
    python local_runner.py --html report.html      # also save HTML report to disk
    python local_runner.py --severity CRITICAL     # show only critical findings
    python local_runner.py --cis                   # show CIS benchmark summary
    python local_runner.py --s3                    # upload JSON report to S3
    python local_runner.py --s3-html                # upload HTML report to S3

Multi-account:
    python local_runner.py --accounts accounts.json --output report.json --html report.html

    accounts.json format:
    [
      {"account_id": "111122223333", "role_arn": "arn:aws:iam::111122223333:role/IAMAuditorCrossAccountRole", "alias": "prod"},
      {"account_id": "444455556666", "role_arn": "arn:aws:iam::444455556666:role/IAMAuditorCrossAccountRole", "alias": "staging"},
      {"account_id": "999900001111", "role_arn": null, "alias": "management"}
    ]
    (role_arn: null means run against the account you're already authenticated into —
     no assume-role call is made for that entry.)
"""

import argparse
import json
import os
import sys
from lambda_function import (
    IAMAuditor, save_report_to_s3, save_to_dynamodb, send_sns_alert,
    build_html_report, save_html_report_to_s3, run_multi_account_audit,
)

# Severity sort order for display
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

SEVERITY_COLORS = {
    "CRITICAL": "\033[91m",   # red
    "HIGH":     "\033[93m",   # yellow
    "MEDIUM":   "\033[94m",   # blue
    "LOW":      "\033[37m",   # grey
}
RESET = "\033[0m"
BOLD  = "\033[1m"


def print_banner():
    print(f"\n{BOLD}{'═' * 60}")
    print("   IAM Security Auditor — Full Scan")
    print(f"{'═' * 60}{RESET}\n")


def print_findings(findings, severity_filter=None):
    filtered = findings
    if severity_filter:
        filtered = [f for f in findings if f["severity"] == severity_filter.upper()]

    filtered.sort(key=lambda x: SEVERITY_ORDER.get(x["severity"], 99))

    if not filtered:
        print("  ✅  No findings match the filter.\n")
        return

    for f in filtered:
        color = SEVERITY_COLORS.get(f["severity"], "")
        cis   = f.get("cis_benchmark", {})
        cis_str = f"  [CIS {cis['control']} L{cis['level']}]" if cis else ""
        acct_str = f"  [{f['account_id']}]" if "account_id" in f else ""
        print(f"{color}[{f['severity']}]{RESET}{cis_str}{acct_str}  {f['resource']}")
        print(f"  Issue : {f['issue']}")
        print(f"  Fix   : {f['recommendation']}")
        if "details" in f:
            print(f"  Detail: {f['details']}")
        print()


def print_cis_summary(cis_summary):
    print(f"\n{BOLD}CIS AWS Foundations Benchmark — IAM Controls{RESET}")
    print(f"{'─' * 60}")
    passes = 0
    fails  = 0
    for ctrl in cis_summary:
        status_color = "\033[92m" if ctrl["status"] == "PASS" else "\033[91m"
        print(
            f"  {status_color}{ctrl['status']}{RESET}  "
            f"CIS {ctrl['control']} (L{ctrl['level']})  {ctrl['title']}"
        )
        if ctrl["status"] == "PASS":
            passes += 1
        else:
            fails += 1
    print(f"\n  Controls: {passes} PASS  /  {fails} FAIL\n")


def print_accounts_summary(accounts):
    print(f"\n{BOLD}Accounts Scanned{RESET}")
    print(f"{'─' * 60}")
    for a in accounts:
        if a.get("error"):
            print(f"  ❌  {a['account_id']} ({a['account_alias']})  —  FAILED: {a['error']}")
        else:
            print(
                f"  ✅  {a['account_id']} ({a['account_alias']})  —  "
                f"C:{a['critical']} H:{a['high']} M:{a['medium']} L:{a['low']}"
            )
    print()


def main():
    parser = argparse.ArgumentParser(description="IAM Security Auditor — local runner")
    parser.add_argument("--output",   help="Save full report JSON to this file path")
    parser.add_argument("--html",     help="Save HTML report to this file path")
    parser.add_argument("--severity", help="Filter displayed findings by severity (CRITICAL|HIGH|MEDIUM|LOW)")
    parser.add_argument("--cis",      action="store_true", help="Print CIS benchmark summary")
    parser.add_argument("--s3",       action="store_true", help="Upload JSON report to S3 (needs S3_BUCKET env var)")
    parser.add_argument("--s3-html",  action="store_true", help="Upload HTML report to S3 (needs S3_BUCKET env var)")
    parser.add_argument("--dynamo",   action="store_true", help="Save audit record to DynamoDB")
    parser.add_argument("--sns",      action="store_true", help="Send SNS alert for critical findings")
    parser.add_argument("--accounts", help="Path to a JSON file listing accounts for a multi-account audit")
    args = parser.parse_args()

    print_banner()

    try:
        if args.accounts:
            with open(args.accounts) as fh:
                accounts = json.load(fh)
            print(f"Running multi-account audit across {len(accounts)} account(s)...\n")
            report = run_multi_account_audit(accounts)
        else:
            auditor  = IAMAuditor()
            findings = auditor.run_all_checks()
            report   = auditor.build_report(findings)
    except Exception as e:
        print(f"\n❌  Audit failed: {e}")
        print("    Check that your AWS credentials are configured and have IAM read access.")
        sys.exit(1)

    # ── Summary ────────────────────────────────────────────────────────────────
    print(f"\n{BOLD}Scan complete{RESET}")
    print(f"  Total findings : {report['total_findings']}")
    print(f"  Critical       : \033[91m{report['critical']}\033[0m")
    print(f"  High           : \033[93m{report['high']}\033[0m")
    print(f"  Medium         : \033[94m{report['medium']}\033[0m")
    print(f"  Low            : {report['low']}\n")
    print("─" * 60)

    # ── Multi-account summary ─────────────────────────────────────────────────
    if "accounts" in report:
        print_accounts_summary(report["accounts"])

    # ── Findings ───────────────────────────────────────────────────────────────
    print_findings(report["findings"], severity_filter=args.severity)

    # ── CIS summary ────────────────────────────────────────────────────────────
    if args.cis:
        print_cis_summary(report["cis_benchmark_summary"])

    # ── Optional persistence ───────────────────────────────────────────────────
    if args.output:
        with open(args.output, "w") as fh:
            json.dump(report, fh, indent=2, default=str)
        print(f"📄  JSON report saved to {args.output}")

    if args.html:
        with open(args.html, "w") as fh:
            fh.write(build_html_report(report))
        print(f"🌐  HTML report saved to {args.html}")

    if args.s3:
        save_report_to_s3(report)

    if args.s3_html:
        save_html_report_to_s3(report)

    if args.dynamo:
        save_to_dynamodb(report)

    if args.sns:
        critical = [f for f in report["findings"] if f["severity"] == "CRITICAL"]
        if critical:
            send_sns_alert(critical, report["audit_id"])
            print(f"📧  SNS alert sent for {len(critical)} critical finding(s)")
        else:
            print("📧  No critical findings — SNS alert skipped")


if __name__ == "__main__":
    main()
