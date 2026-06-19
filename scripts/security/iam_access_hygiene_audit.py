#!/usr/bin/env python3
"""Audit IAM credential hygiene, unused identities, and risky identity policies.

The script is read-only. It reports access keys that are old or unused, IAM
users without MFA, roles that have not been used recently, and wildcard policy
statements. It optionally requests IAM Access Advisor data and validates each
policy document with IAM Access Analyzer.

Typical permissions:
  iam:ListUsers, iam:ListRoles, iam:ListAccessKeys, iam:GetAccessKeyLastUsed
  iam:ListMFADevices, iam:GetRole, iam:ListAttached*, iam:List*Policies
  iam:Get*Policy, iam:GenerateServiceLastAccessedDetails
  iam:GetServiceLastAccessedDetails, access-analyzer:ValidatePolicy

Examples:
  python iam_access_hygiene_audit.py --region us-east-1
  python iam_access_hygiene_audit.py --region us-east-1 --include-aws-managed
  python iam_access_hygiene_audit.py --region us-east-1 --skip-access-advisor --json
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Iterable


SENSITIVE_WILDCARD_ACTIONS = {"*", "*:*"}


def iso(value: datetime | None) -> str:
    if not value:
        return "never"
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def age_days(value: datetime, now: datetime) -> int:
    return max(0, (now - value.astimezone(UTC)).days)


def paged(client: Any, operation: str, result_key: str, **kwargs: Any) -> Iterable[dict[str, Any]]:
    for page in client.get_paginator(operation).paginate(**kwargs):
        yield from page.get(result_key, [])


def is_customer_managed(policy_arn: str) -> bool:
    return ":policy/" in policy_arn and ":aws:policy/" not in policy_arn


def list_principals(iam: Any) -> list[dict[str, str]]:
    principals: list[dict[str, str]] = []
    for user in paged(iam, "list_users", "Users"):
        principals.append({"type": "user", "name": user["UserName"], "arn": user["Arn"]})
    for role in paged(iam, "list_roles", "Roles"):
        principals.append({"type": "role", "name": role["RoleName"], "arn": role["Arn"]})
    return principals


def user_mfa_enabled(iam: Any, user_name: str) -> bool:
    return bool(iam.list_mfa_devices(UserName=user_name).get("MFADevices", []))


def access_key_findings(
    iam: Any,
    user_name: str,
    now: datetime,
    max_key_age: int,
    mfa_enabled: bool,
) -> list[dict[str, Any]]:
    findings = []
    for key in paged(iam, "list_access_keys", "AccessKeyMetadata", UserName=user_name):
        created = key["CreateDate"]
        last_used = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"]).get("AccessKeyLastUsed", {})
        last_used_date = last_used.get("LastUsedDate")
        reasons = []
        if key.get("Status") != "Active":
            reasons.append("inactive")
        if age_days(created, now) >= max_key_age:
            reasons.append(f"age>={max_key_age}d")
        if not last_used_date:
            reasons.append("never_used")
        if not mfa_enabled:
            reasons.append("owner_no_mfa")
        if reasons:
            findings.append(
                {
                    "type": "access_key",
                    "principal": user_name,
                    "access_key_id": key["AccessKeyId"],
                    "status": key.get("Status", "Unknown"),
                    "created": iso(created),
                    "age_days": age_days(created, now),
                    "last_used": iso(last_used_date),
                    "last_used_service": last_used.get("ServiceName", ""),
                    "reasons": reasons,
                }
            )
    return findings


def role_last_used_finding(iam: Any, role_name: str, now: datetime, unused_days: int) -> dict[str, Any] | None:
    role = iam.get_role(RoleName=role_name)["Role"]
    last_used = role.get("RoleLastUsed", {}).get("LastUsedDate")
    if not last_used or age_days(last_used, now) >= unused_days:
        reason = "never_used" if not last_used else f"unused>={unused_days}d"
        return {
            "type": "role",
            "principal": role_name,
            "last_used": iso(last_used),
            "reasons": [reason],
        }
    return None


def wait_for_access_advisor(iam: Any, principal_arn: str, wait_seconds: int) -> dict[str, Any]:
    job_id = iam.generate_service_last_accessed_details(Arn=principal_arn, Granularity="ACTION_LEVEL")["JobId"]
    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        response = iam.get_service_last_accessed_details(JobId=job_id, MaxItems=100)
        status = response.get("JobStatus", "UNKNOWN")
        if status == "COMPLETED":
            services = response.get("ServicesLastAccessed", [])
            last_authenticated = max(
                (service.get("LastAuthenticated") for service in services if service.get("LastAuthenticated")),
                default=None,
            )
            return {
                "status": status,
                "last_authenticated": iso(last_authenticated),
                "services": [
                    {
                        "service": service.get("ServiceName", "unknown"),
                        "last_authenticated": iso(service.get("LastAuthenticated")),
                        "actions": [
                            {"action": action.get("ActionName", "unknown"), "last_accessed": iso(action.get("LastAccessedTime"))}
                            for action in service.get("TrackedActionsLastAccessed", [])
                        ],
                    }
                    for service in services
                ],
            }
        if status in {"FAILED", "CANCELED"}:
            return {"status": status, "last_authenticated": "unknown", "services": []}
        time.sleep(2)
    return {"status": "TIMED_OUT", "last_authenticated": "unknown", "services": []}


def policy_document(iam: Any, policy_arn: str) -> dict[str, Any]:
    policy = iam.get_policy(PolicyArn=policy_arn)["Policy"]
    version = iam.get_policy_version(PolicyArn=policy_arn, VersionId=policy["DefaultVersionId"])
    return version["PolicyVersion"]["Document"]


def statements(document: dict[str, Any]) -> list[dict[str, Any]]:
    statement = document.get("Statement", [])
    return statement if isinstance(statement, list) else [statement]


def values(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


def wildcard_reasons(document: dict[str, Any]) -> list[str]:
    reasons = []
    for index, statement in enumerate(statements(document), start=1):
        if statement.get("Effect", "Allow") != "Allow":
            continue
        actions = values(statement.get("Action", []))
        resources = values(statement.get("Resource", []))
        action_wildcard = "NotAction" in statement or any(
            action in SENSITIVE_WILDCARD_ACTIONS or action.endswith(":*") for action in actions
        )
        resource_wildcard = "NotResource" in statement or "*" in resources
        if action_wildcard and resource_wildcard:
            reasons.append(f"statement {index}: broad action and resource scope")
        elif action_wildcard:
            reasons.append(f"statement {index}: broad action scope")
        elif resource_wildcard:
            reasons.append(f"statement {index}: broad resource scope")
    return reasons


def analyzer_messages(access_analyzer: Any, document: dict[str, Any]) -> list[str]:
    response = access_analyzer.validate_policy(
        policyDocument=json.dumps(document),
        policyType="IDENTITY_POLICY",
    )
    messages = []
    for finding in response.get("findings", []):
        if finding.get("findingType") in {"ERROR", "SECURITY_WARNING", "WARNING"}:
            messages.append(f"{finding.get('findingType')}: {finding.get('issueCode', 'unknown')}")
    return messages


def attached_policies(iam: Any, principal: dict[str, str], include_aws_managed: bool) -> list[tuple[str, dict[str, Any]]]:
    policies: list[tuple[str, dict[str, Any]]] = []
    if principal["type"] == "user":
        managed = paged(iam, "list_attached_user_policies", "AttachedPolicies", UserName=principal["name"])
        inline_names = paged(iam, "list_user_policies", "PolicyNames", UserName=principal["name"])
        for policy in managed:
            if include_aws_managed or is_customer_managed(policy["PolicyArn"]):
                policies.append((policy["PolicyArn"], policy_document(iam, policy["PolicyArn"])))
        for name in inline_names:
            document = iam.get_user_policy(UserName=principal["name"], PolicyName=name)["PolicyDocument"]
            policies.append((f"inline:user/{principal['name']}/{name}", document))
        for group in paged(iam, "list_groups_for_user", "Groups", UserName=principal["name"]):
            group_name = group["GroupName"]
            group_managed = paged(iam, "list_attached_group_policies", "AttachedPolicies", GroupName=group_name)
            group_inline = paged(iam, "list_group_policies", "PolicyNames", GroupName=group_name)
            for policy in group_managed:
                if include_aws_managed or is_customer_managed(policy["PolicyArn"]):
                    policies.append((f"group:{group_name}/{policy['PolicyArn']}", policy_document(iam, policy["PolicyArn"])))
            for name in group_inline:
                document = iam.get_group_policy(GroupName=group_name, PolicyName=name)["PolicyDocument"]
                policies.append((f"inline:group/{group_name}/{name}", document))
    else:
        managed = paged(iam, "list_attached_role_policies", "AttachedPolicies", RoleName=principal["name"])
        inline_names = paged(iam, "list_role_policies", "PolicyNames", RoleName=principal["name"])
        for policy in managed:
            if include_aws_managed or is_customer_managed(policy["PolicyArn"]):
                policies.append((policy["PolicyArn"], policy_document(iam, policy["PolicyArn"])))
        for name in inline_names:
            document = iam.get_role_policy(RoleName=principal["name"], PolicyName=name)["PolicyDocument"]
            policies.append((f"inline:role/{principal['name']}/{name}", document))
    return policies


def audit(iam: Any, access_analyzer: Any | None, args: argparse.Namespace) -> dict[str, list[dict[str, Any]]]:
    now = datetime.now(UTC)
    report: dict[str, list[dict[str, Any]]] = {
        "identity_findings": [],
        "access_key_findings": [],
        "policy_findings": [],
        "access_advisor": [],
    }
    for principal in list_principals(iam):
        if principal["type"] == "user":
            mfa_enabled = user_mfa_enabled(iam, principal["name"])
            if not mfa_enabled:
                report["identity_findings"].append(
                    {"type": "user", "principal": principal["name"], "reasons": ["no_mfa_device"]}
                )
            report["access_key_findings"].extend(
                access_key_findings(iam, principal["name"], now, args.max_key_age_days, mfa_enabled)
            )
        else:
            finding = role_last_used_finding(iam, principal["name"], now, args.unused_days)
            if finding:
                report["identity_findings"].append(finding)

        if not args.skip_access_advisor:
            advisor = wait_for_access_advisor(iam, principal["arn"], args.advisor_wait_seconds)
            advisor.update({"principal": principal["name"], "principal_type": principal["type"]})
            report["access_advisor"].append(advisor)

        for policy_name, document in attached_policies(iam, principal, args.include_aws_managed):
            reasons = wildcard_reasons(document)
            analyzer = analyzer_messages(access_analyzer, document) if access_analyzer else []
            if reasons or analyzer:
                report["policy_findings"].append(
                    {
                        "type": "policy",
                        "principal": principal["name"],
                        "policy": policy_name,
                        "reasons": reasons,
                        "access_analyzer": analyzer,
                    }
                )
    return report


def print_table(report: dict[str, list[dict[str, Any]]]) -> None:
    total = sum(len(items) for key, items in report.items() if key != "access_advisor")
    print("IAM Access Hygiene Audit")
    print("========================")
    print(f"Actionable findings: {total}")
    print()
    for heading, key in (("Identity", "identity_findings"), ("Access keys", "access_key_findings"), ("Policies", "policy_findings")):
        print(f"{heading} findings")
        print("-" * (len(heading) + 9))
        if not report[key]:
            print("None")
        for item in report[key]:
            subject = item.get("principal", "")
            extra = item.get("policy") or item.get("access_key_id") or ""
            reasons = "; ".join(item.get("reasons", []) + item.get("access_analyzer", []))
            print(f"{subject:<32} {extra:<45} {reasons}")
        print()
    if report["access_advisor"]:
        print("Access Advisor status")
        print("--------------------")
        for item in report["access_advisor"]:
            print(f"{item['principal']:<32} {item['status']:<12} {item['last_authenticated']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Read-only IAM credential and policy hygiene audit.")
    parser.add_argument("--region", required=True, help="AWS region for the Access Analyzer client.")
    parser.add_argument("--max-key-age-days", type=int, default=90, help="Flag access keys this old or older. Default: 90.")
    parser.add_argument("--unused-days", type=int, default=90, help="Flag roles unused for this many days. Default: 90.")
    parser.add_argument("--include-aws-managed", action="store_true", help="Also scan AWS-managed attached policies.")
    parser.add_argument("--skip-access-advisor", action="store_true", help="Skip asynchronous IAM service-last-accessed requests.")
    parser.add_argument("--skip-access-analyzer", action="store_true", help="Skip IAM Access Analyzer policy validation.")
    parser.add_argument("--advisor-wait-seconds", type=int, default=30, help="Maximum wait per Access Advisor job. Default: 30.")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of a table.")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.max_key_age_days < 1 or args.unused_days < 1 or args.advisor_wait_seconds < 1:
        print("ERROR: day and wait thresholds must be positive.", file=sys.stderr)
        return 2
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        print("ERROR: boto3 is required. Install it with: pip install -r requirements.txt", file=sys.stderr)
        return 2
    try:
        session = boto3.Session(region_name=args.region)
        report = audit(session.client("iam"), None if args.skip_access_analyzer else session.client("accessanalyzer"), args)
        if args.json:
            print(json.dumps(report, indent=2, default=str))
        else:
            print_table(report)
        return 1 if any(report[key] for key in ("identity_findings", "access_key_findings", "policy_findings")) else 0
    except (BotoCoreError, ClientError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
