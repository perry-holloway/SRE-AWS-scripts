# SRE and AWS Automation Scripts

This repository is a collection of practical scripts for Site Reliability Engineering, observability, AWS operations, cloud governance, and security automation.

The scripts are organized by domain:

- `scripts/observability`: log analysis, health checks, SLO checks, and latency calculations
- `scripts/reliability`: retry and resilience patterns for unreliable operations
- `scripts/aws`: AWS operational automation, tagging, security patching, drift detection, and log triage
- `scripts/security`: read-only IAM, S3, and network security audits
- `scripts/utilities`: standalone helper scripts for config validation, memory calculation, and JSON parsing
- `examples`: sample input files used to test or demonstrate the scripts

Most scripts are intentionally safe by default. Destructive or infrastructure-changing AWS scripts generally require an explicit `--execute` flag.

## Quick Start

Clone the repository, then run scripts directly with Python or Bash:

```bash
python scripts/observability/log_analyzer.py examples/sample.log
python scripts/observability/latency_percentiles.py examples/sample_metrics.csv --field latency_ms
python scripts/utilities/config_validator.py examples/sample_config.json examples/sample_schema.json
```

Optional Python dependencies:

```bash
pip install -r requirements.txt
```

AWS scripts require configured AWS credentials and permissions for the APIs they call.

## Script Index

### Observability

| Script | Purpose |
| --- | --- |
| `scripts/observability/log_analyzer.py` | Parses JSON, Apache/Nginx, and generic logs to report error rates, status codes, top IPs, and slow requests. |
| `scripts/observability/endpoint_log_analyzer.py` | Aggregates request count, 5xx error rate, average response time, and slow endpoint warnings for a simple access-log format. |
| `scripts/observability/top_ip_addresses.py` | Returns the most frequently requested IP addresses from Apache/Nginx access logs. |
| `scripts/observability/latency_percentiles.py` | Calculates p50/p95/p99 and other latency percentiles from CSV, JSON, JSONL, or NDJSON metrics. |
| `scripts/observability/service_health_check.py` | HTTP health checker with response-time, status-code, timeout, and required-text thresholds. |
| `scripts/observability/service_health_checker.py` | Concurrent standard-library health checker for a file of service URLs. |
| `scripts/observability/service_health_check.sh` | Bash/curl version of the service health checker. |
| `scripts/observability/top_error_endpoints.py` | Ranks endpoints by their 5xx error rate from a simple status-and-path log. |
| `scripts/observability/sliding_window_alert.py` | Evaluates error-rate alert and recovery transitions over a sliding time window. |
| `scripts/observability/slo_breach_checker.py` | Robust SLO breach checker for SLI data in CSV, JSON, JSONL, or NDJSON. |
| `scripts/observability/SLI_SLO_breach.py` | Simple CSV-only SLO breach checker for `timestamp`, `good_events`, and `total_events`. |

### Reliability

| Script | Purpose |
| --- | --- |
| `scripts/reliability/retry_with_backoff.py` | Retries temporary HTTP failures with exponential backoff, jitter, and bounded attempts. |

### AWS Automation

| Script | Purpose |
| --- | --- |
| `scripts/aws/ec2_asg_health_remediator.py` | Checks EC2 health in an Auto Scaling Group and optionally terminates unhealthy instances so the ASG replaces them. |
| `scripts/aws/cloudtrail_auto_tagger.py` | Lambda-ready CloudTrail/EventBridge auto-tagger for newly provisioned AWS resources. |
| `scripts/aws/aws_log_bedrock_triage.py` | Uses Amazon Bedrock to triage CloudWatch, CloudTrail, or local logs and optionally post reports to SNS or SSM OpsCenter. |
| `scripts/aws/aws_vulnerability_patch_routine.py` | Queries Amazon Inspector findings and optionally patches affected online EC2 instances through SSM Patch Manager. |
| `scripts/aws/aws_cleanup_storage_network_logs.sh` | Finds unused EBS volumes, unassociated Elastic IPs, and exports older CloudWatch Logs to S3. |
| `scripts/aws/terraform_aws_drift_alert.sh` | Detects Terraform drift with `terraform plan -refresh-only` and sends SNS or webhook alerts. |

### Security Audits

| Script | Purpose |
| --- | --- |
| `scripts/security/iam_access_hygiene_audit.py` | Flags IAM users without MFA, old or unused access keys, unused roles, and wildcard policies; optionally enriches results with IAM Access Advisor and Access Analyzer findings. |
| `scripts/security/s3_security_audit.py` | Scans S3 buckets for public-access gaps, public ACLs, missing SSE-S3/SSE-KMS encryption, disabled versioning, missing public-ACL deny policy, and AWS Config compliance state. |
| `scripts/security/network_security_audit.py` | Finds public ingress to SSH, RDP, and common database ports, unattached security groups, and available ENIs. |
| `scripts/security/ssm_cve_patch_audit_lambda.py` | Scheduled Lambda that correlates SSM EC2 inventory and Patch Manager state with Amazon Inspector CVE findings, optionally enriching them from NVD and reporting to S3 or SNS. |

### Utilities

| Script | Purpose |
| --- | --- |
| `scripts/utilities/config_validator.py` | Validates JSON/YAML config files against a small schema format. |
| `scripts/utilities/find_high_cpu_servers.py` | Recursively parses nested JSON and returns hostnames where CPU saturation exceeds a threshold. |
| `scripts/utilities/process_memory_and_log_cleanup.py` | Calculates process private memory and performs dry-run log cleanup for old `.log` files. |

## Safety Notes

- Review AWS scripts before running with `--execute`.
- Use least-privilege IAM roles.
- Test in a non-production AWS account first.
- Keep destructive remediation behind human approval unless your runbook is fully tested.
- Avoid committing real logs, secrets, credentials, Terraform state files, or AWS account-specific artifacts.

## GitHub CI

The included GitHub Actions workflow performs lightweight checks:

- Python syntax compilation for all `.py` files under `scripts`
- Bash syntax checks for all `.sh` files under `scripts`

It does not call AWS APIs or run destructive actions.
