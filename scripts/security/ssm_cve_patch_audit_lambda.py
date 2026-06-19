#!/usr/bin/env python3
"""Scheduled Lambda for EC2 patch exposure reporting.

The Lambda is intentionally read-only. It cross-references:
  * SSM managed-node inventory and Patch Manager state
  * Amazon Inspector active EC2 package-vulnerability findings
  * Optional NVD CVE enrichment for the Inspector CVE IDs

This makes a practical companion to STIG-hardened images: it reports nodes
whose assigned Patch Manager baseline still has missing patches, along with the
specific package CVEs Inspector identifies. It does not install patches.

Required Lambda permissions:
  ssm:DescribeInstanceInformation, ssm:GetInventory,
  ssm:DescribeInstancePatchStates, inspector2:ListFindings

Optional output permissions:
  s3:PutObject for REPORT_BUCKET, sns:Publish for SNS_TOPIC_ARN

Environment variables:
  MAX_INSTANCES=200              Maximum SSM managed EC2 nodes to assess
  MAX_FINDINGS=1000              Maximum active Inspector findings to assess
  REPORT_BUCKET=optional-bucket  Store the full JSON report in S3
  REPORT_PREFIX=security-reports/ Prefix for S3 reports
  SNS_TOPIC_ARN=optional-topic   Publish a concise summary
  STIG_BASELINE_NAME=optional    Name of the applicable STIG patch baseline
  NVD_ENRICHMENT=false           Set true to enrich a limited set of CVEs
  NVD_API_KEY=optional-key       NVD API key, when enrichment is enabled
  MAX_CVES_TO_ENRICH=20          Limit external NVD lookups per invocation

Schedule example: EventBridge cron(0 12 * * ? *)
"""

from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from datetime import UTC, datetime
from typing import Any, Iterable


def env_int(name: str, default: int) -> int:
    value = int(os.environ.get(name, str(default)))
    if value < 1:
        raise ValueError(f"{name} must be positive")
    return value


def chunks(values: list[str], size: int) -> Iterable[list[str]]:
    for start in range(0, len(values), size):
        yield values[start : start + size]


def paged(client: Any, operation: str, result_key: str, **kwargs: Any) -> Iterable[dict[str, Any]]:
    for page in client.get_paginator(operation).paginate(**kwargs):
        yield from page.get(result_key, [])


def managed_ec2_nodes(ssm: Any, maximum: int) -> list[dict[str, Any]]:
    nodes = []
    for item in paged(ssm, "describe_instance_information", "InstanceInformationList"):
        if item.get("ResourceType") not in {None, "EC2Instance"}:
            continue
        nodes.append(item)
        if len(nodes) >= maximum:
            break
    return nodes


def patch_states(ssm: Any, instance_ids: list[str]) -> dict[str, dict[str, Any]]:
    states: dict[str, dict[str, Any]] = {}
    for batch in chunks(instance_ids, 50):
        response = ssm.describe_instance_patch_states(InstanceIds=batch)
        for state in response.get("InstancePatchStates", []):
            states[state["InstanceId"]] = state
    return states


def inventory_packages(ssm: Any, instance_id: str) -> list[dict[str, str]]:
    response = ssm.get_inventory(
        Filters=[{"Key": "AWS:InstanceInformation.InstanceId", "Values": [instance_id], "Type": "Equal"}],
        ResultAttributes=[{"TypeName": "AWS:Application"}],
    )
    packages = []
    for entity in response.get("Entities", []):
        content = entity.get("Data", {}).get("AWS:Application", {}).get("Content", [])
        for package in content:
            name = package.get("Name")
            if name:
                packages.append({"name": str(name), "version": str(package.get("Version", "unknown"))})
    return packages


def instance_id_from_finding(finding: dict[str, Any]) -> str | None:
    for resource in finding.get("resources", []):
        if resource.get("type") == "AWS_EC2_INSTANCE" and resource.get("id"):
            return str(resource["id"]).rsplit("/", 1)[-1]
    return None


def active_package_findings(inspector: Any, maximum: int) -> dict[str, list[dict[str, Any]]]:
    by_instance: dict[str, list[dict[str, Any]]] = defaultdict(list)
    filter_criteria = {
        "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
        "findingType": [{"comparison": "EQUALS", "value": "PACKAGE_VULNERABILITY"}],
        "resourceType": [{"comparison": "EQUALS", "value": "AWS_EC2_INSTANCE"}],
    }
    count = 0
    for finding in inspector.get_paginator("list_findings").paginate(filterCriteria=filter_criteria):
        for item in finding.get("findings", []):
            instance_id = instance_id_from_finding(item)
            if not instance_id:
                continue
            details = item.get("packageVulnerabilityDetails", {})
            packages = [
                {
                    "name": package.get("name", "unknown"),
                    "installed_version": package.get("version", "unknown"),
                    "fixed_in_version": package.get("fixedInVersion", "not_available"),
                }
                for package in details.get("vulnerablePackages", [])
            ]
            by_instance[instance_id].append(
                {
                    "cve_id": details.get("vulnerabilityId", item.get("title", "unknown")),
                    "severity": item.get("severity", "UNKNOWN"),
                    "title": item.get("title", "Untitled finding"),
                    "packages": packages,
                }
            )
            count += 1
            if count >= maximum:
                return by_instance
    return by_instance


def nvd_enrichment(cve_ids: list[str], maximum: int) -> dict[str, dict[str, Any]]:
    if os.environ.get("NVD_ENRICHMENT", "false").lower() != "true":
        return {}
    base_url = os.environ.get("NVD_API_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0")
    headers = {"User-Agent": "ssm-cve-patch-audit-lambda"}
    if os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    enrichment = {}
    for cve_id in cve_ids[:maximum]:
        url = f"{base_url}?{urllib.parse.urlencode({'cveId': cve_id})}"
        try:
            request = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(request, timeout=8) as response:  # noqa: S310 - trusted configured CVE endpoint
                payload = json.load(response)
            cve = payload.get("vulnerabilities", [{}])[0].get("cve", {})
            metrics = cve.get("metrics", {})
            metric = (metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30") or metrics.get("cvssMetricV2") or [{}])[0]
            enrichment[cve_id] = {
                "nvd_score": metric.get("cvssData", {}).get("baseScore"),
                "nvd_severity": metric.get("cvssData", {}).get("baseSeverity"),
            }
        except (OSError, ValueError, IndexError, KeyError):
            enrichment[cve_id] = {"nvd_status": "lookup_failed"}
    return enrichment


def node_report(
    node: dict[str, Any],
    state: dict[str, Any],
    inventory: list[dict[str, str]],
    cves: list[dict[str, Any]],
    enrichment: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    package_names = {item["name"].lower() for item in inventory}
    cve_rows = []
    for cve in cves:
        cve_rows.append(
            {
                **cve,
                "inventory_match": any(package["name"].lower() in package_names for package in cve["packages"]),
                "nvd": enrichment.get(cve["cve_id"], {}),
            }
        )
    missing_count = int(state.get("MissingCount", 0))
    failed_count = int(state.get("FailedCount", 0))
    return {
        "instance_id": node["InstanceId"],
        "platform": node.get("PlatformName", "Unknown"),
        "ping_status": node.get("PingStatus", "Unknown"),
        "last_ping": node.get("LastPingDateTime"),
        "inventory_package_count": len(inventory),
        "patch_state": {
            "missing_count": missing_count,
            "failed_count": failed_count,
            "installed_pending_reboot_count": int(state.get("InstalledPendingRebootCount", 0)),
            "operation_end_time": state.get("OperationEndTime"),
        },
        "cve_findings": cve_rows,
        "requires_attention": missing_count > 0 or failed_count > 0 or bool(cve_rows),
    }


def build_report(ssm: Any, inspector: Any, maximum_instances: int, maximum_findings: int) -> dict[str, Any]:
    nodes = managed_ec2_nodes(ssm, maximum_instances)
    instance_ids = [node["InstanceId"] for node in nodes]
    states = patch_states(ssm, instance_ids) if instance_ids else {}
    cves = active_package_findings(inspector, maximum_findings)
    inventories = {instance_id: inventory_packages(ssm, instance_id) for instance_id in instance_ids}
    cve_ids = sorted({item["cve_id"] for findings in cves.values() for item in findings if item["cve_id"].startswith("CVE-")})
    enrichment = nvd_enrichment(cve_ids, env_int("MAX_CVES_TO_ENRICH", 20))
    instances = [node_report(node, states.get(node["InstanceId"], {}), inventories[node["InstanceId"]], cves.get(node["InstanceId"], []), enrichment) for node in nodes]
    attention = [item for item in instances if item["requires_attention"]]
    severity_counts = Counter(cve["severity"] for item in attention for cve in item["cve_findings"])
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "stig_baseline_context": os.environ.get("STIG_BASELINE_NAME", "not_configured"),
        "summary": {
            "managed_ec2_nodes": len(nodes),
            "nodes_requiring_attention": len(attention),
            "active_cve_findings": sum(len(item["cve_findings"]) for item in attention),
            "cve_severity_counts": dict(severity_counts),
            "max_instances": maximum_instances,
            "max_findings": maximum_findings,
        },
        "instances_requiring_attention": attention,
    }


def publish_outputs(session: Any, report: dict[str, Any]) -> dict[str, str]:
    outputs = {}
    body = json.dumps(report, default=str, indent=2)
    bucket = os.environ.get("REPORT_BUCKET")
    if bucket:
        prefix = os.environ.get("REPORT_PREFIX", "security-reports/").strip("/")
        timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        key = f"{prefix}/ssm-cve-patch-audit-{timestamp}.json"
        session.client("s3").put_object(Bucket=bucket, Key=key, Body=body.encode(), ContentType="application/json")
        outputs["s3_uri"] = f"s3://{bucket}/{key}"
    topic_arn = os.environ.get("SNS_TOPIC_ARN")
    if topic_arn:
        summary = report["summary"]
        session.client("sns").publish(
            TopicArn=topic_arn,
            Subject="EC2 patch exposure audit",
            Message=(
                f"Managed EC2 nodes: {summary['managed_ec2_nodes']}\n"
                f"Nodes requiring attention: {summary['nodes_requiring_attention']}\n"
                f"Active CVE findings: {summary['active_cve_findings']}\n"
                f"CVE severity counts: {json.dumps(summary['cve_severity_counts'])}"
            ),
        )
        outputs["sns_topic_arn"] = topic_arn
    return outputs


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """Run from an EventBridge schedule or a direct Lambda invocation."""
    import boto3

    session = boto3.Session(region_name=os.environ.get("AWS_REGION"))
    report = build_report(
        ssm=session.client("ssm"),
        inspector=session.client("inspector2"),
        maximum_instances=env_int("MAX_INSTANCES", 200),
        maximum_findings=env_int("MAX_FINDINGS", 1000),
    )
    outputs = publish_outputs(session, report)
    response = {"summary": report["summary"], "outputs": outputs, "preview": report["instances_requiring_attention"][:20]}
    print(json.dumps(response, default=str))
    return {"statusCode": 200, "body": json.dumps(response, default=str)}
