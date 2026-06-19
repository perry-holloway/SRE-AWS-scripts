# Security Audits

These scripts perform read-only AWS security checks. They exit `0` when no actionable findings are found, `1` when findings exist, and `2` for configuration or AWS API errors.

## IAM and Access Hygiene

`iam_access_hygiene_audit.py` reviews IAM users, roles, active access keys, direct and group-derived identity policies. It flags MFA gaps, access keys older than 90 days or never used, unused roles, and policy statements with wildcard actions or resources. It can also request IAM Access Advisor service/action last-used data and validate policies with AWS Access Analyzer.

```bash
python scripts/security/iam_access_hygiene_audit.py --region us-east-1
```

Access Advisor is asynchronous and may make the audit slower in larger accounts. Use `--skip-access-advisor` for a faster credential and policy-only scan. AWS-managed policies are skipped unless `--include-aws-managed` is passed.

## S3 Security

`s3_security_audit.py` checks each bucket for account/bucket public-access-block settings, public ACL grants, default SSE-S3 or SSE-KMS encryption, versioning, and a bucket policy that explicitly denies public ACLs. It also reports the configured compliance state for the standard AWS Config public-read and public-write rules.

```bash
python scripts/security/s3_security_audit.py --region us-east-1
```

## Security Groups and ENIs

`network_security_audit.py` detects public IPv4 or IPv6 ingress to SSH, RDP, common databases, Redis, Elasticsearch, and MongoDB. It also reports non-default security groups that are not attached to an ENI, distinguishing groups referenced by another security group from deletion candidates, plus available ENIs with no attachment.

```bash
python scripts/security/network_security_audit.py --region us-east-1
```

Use `--json` with any script for machine-readable output. Review all findings before changing IAM, S3, security groups, or network interfaces.
