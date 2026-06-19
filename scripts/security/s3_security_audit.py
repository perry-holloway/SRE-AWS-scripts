#!/usr/bin/env python3
"""Read-only audit for S3 public-access controls, encryption, and versioning.

Typical permissions:
  s3:ListAllMyBuckets, s3:GetBucketLocation, s3:GetBucketPublicAccessBlock
  s3:GetBucketAcl, s3:GetBucketEncryption, s3:GetBucketVersioning
  s3:GetBucketPolicy, config:DescribeComplianceByConfigRule

Examples:
  python s3_security_audit.py --region us-east-1
  python s3_security_audit.py --region us-east-1 --json
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any


PUBLIC_GRANTEES = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}
REQUIRED_PAB = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
CONFIG_RULES = ("s3-bucket-public-read-prohibited", "s3-bucket-public-write-prohibited")


def policy_blocks_public_acls(policy_text: str | None) -> bool:
    if not policy_text:
        return False
    try:
        statements = json.loads(policy_text).get("Statement", [])
    except json.JSONDecodeError:
        return False
    if not isinstance(statements, list):
        statements = [statements]
    for statement in statements:
        if statement.get("Effect") != "Deny":
            continue
        condition = statement.get("Condition", {})
        serialized = json.dumps(condition).lower()
        if "x-amz-acl" in serialized and any(value in serialized for value in ("public-read", "public-read-write", "authenticated-read")):
            return True
    return False


def config_status(config: Any, bucket_name: str) -> dict[str, str]:
    statuses: dict[str, str] = {}
    for rule in CONFIG_RULES:
        try:
            paginator = config.get_paginator("get_compliance_details_by_config_rule")
            status = "NOT_EVALUATED"
            for page in paginator.paginate(
                ConfigRuleName=rule,
                ComplianceTypes=["COMPLIANT", "NON_COMPLIANT", "NOT_APPLICABLE", "INSUFFICIENT_DATA"],
            ):
                for evaluation in page.get("EvaluationResults", []):
                    qualifier = evaluation.get("EvaluationResultIdentifier", {}).get("EvaluationResultQualifier", {})
                    if qualifier.get("ResourceId") == bucket_name:
                        status = evaluation.get("ComplianceType", "UNKNOWN")
                        break
                if status != "NOT_EVALUATED":
                    break
            statuses[rule] = status
        except config.exceptions.NoSuchConfigRuleException:
            statuses[rule] = "NOT_CONFIGURED"
    return statuses


def exception_code(exc: Exception) -> str:
    return getattr(exc, "response", {}).get("Error", {}).get("Code", "Unknown")


def audit_bucket(s3: Any, config: Any, bucket_name: str) -> dict[str, Any]:
    findings: list[str] = []
    try:
        location = s3.get_bucket_location(Bucket=bucket_name).get("LocationConstraint") or "us-east-1"
    except Exception:
        location = "unknown"

    try:
        pab = s3.get_public_access_block(Bucket=bucket_name)["PublicAccessBlockConfiguration"]
        missing_pab = [name for name in REQUIRED_PAB if not pab.get(name, False)]
        if missing_pab:
            findings.append("public_access_block_missing:" + ",".join(missing_pab))
    except Exception as exc:
        if exception_code(exc) in {"NoSuchPublicAccessBlockConfiguration", "NoSuchPublicAccessBlock"}:
            findings.append("public_access_block_missing:all")
        else:
            raise

    try:
        grants = s3.get_bucket_acl(Bucket=bucket_name).get("Grants", [])
        if any(grant.get("Grantee", {}).get("URI") in PUBLIC_GRANTEES for grant in grants):
            findings.append("public_or_authenticated_acl_grant")
    except Exception:
        findings.append("bucket_acl_unreadable")

    encryption = "missing"
    try:
        rules = s3.get_bucket_encryption(Bucket=bucket_name)["ServerSideEncryptionConfiguration"]["Rules"]
        encryption = rules[0].get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm", "unknown") if rules else "missing"
        if encryption not in {"AES256", "aws:kms"}:
            findings.append("default_encryption_missing")
    except Exception as exc:
        if exception_code(exc) in {"ServerSideEncryptionConfigurationNotFoundError", "NoSuchServerSideEncryptionConfiguration"}:
            findings.append("default_encryption_missing")
        else:
            raise

    versioning = s3.get_bucket_versioning(Bucket=bucket_name).get("Status", "Disabled")
    if versioning != "Enabled":
        findings.append("versioning_not_enabled")

    policy = None
    try:
        policy = s3.get_bucket_policy(Bucket=bucket_name).get("Policy")
    except Exception as exc:
        if exception_code(exc) not in {"NoSuchBucketPolicy", "NoSuchBucket"}:
            raise
    if not policy_blocks_public_acls(policy):
        findings.append("bucket_policy_does_not_explicitly_deny_public_acls")

    return {
        "bucket": bucket_name,
        "region": location,
        "default_encryption": encryption,
        "versioning": versioning,
        "config_rules": config_status(config, bucket_name),
        "findings": findings,
    }


def print_table(results: list[dict[str, Any]]) -> None:
    print("S3 Security Audit")
    print("=================")
    print(f"Buckets scanned: {len(results)}")
    print(f"Buckets with findings: {sum(bool(item['findings']) for item in results)}")
    print()
    print(f"{'Bucket':<42} {'Encryption':<10} {'Versioning':<10} Findings")
    print("-" * 112)
    for item in results:
        findings = "; ".join(item["findings"]) or "OK"
        print(f"{item['bucket']:<42} {item['default_encryption']:<10} {item['versioning']:<10} {findings}")
        for rule, status in item["config_rules"].items():
            print(f"  AWS Config {rule}: {status}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only S3 security audit.")
    parser.add_argument("--region", required=True, help="AWS region for AWS Config.")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of a table.")
    args = parser.parse_args()
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        print("ERROR: boto3 is required. Install it with: pip install -r requirements.txt", file=sys.stderr)
        return 2
    try:
        session = boto3.Session(region_name=args.region)
        s3 = session.client("s3")
        config = session.client("config")
        results = [audit_bucket(s3, config, bucket["Name"]) for bucket in s3.list_buckets().get("Buckets", [])]
        if args.json:
            print(json.dumps(results, indent=2, default=str))
        else:
            print_table(results)
        return 1 if any(item["findings"] for item in results) else 0
    except (BotoCoreError, ClientError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
