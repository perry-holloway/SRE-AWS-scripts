#!/usr/bin/env python3
"""Read-only audit for public security-group ingress and unused network objects.

Typical permissions:
  ec2:DescribeSecurityGroups, ec2:DescribeNetworkInterfaces

Examples:
  python network_security_audit.py --region us-east-1
  python network_security_audit.py --region us-east-1 --json
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Iterable


SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB"}
PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}


def paged(client: Any, operation: str, result_key: str, **kwargs: Any) -> Iterable[dict[str, Any]]:
    for page in client.get_paginator(operation).paginate(**kwargs):
        yield from page.get(result_key, [])


def port_matches(permission: dict[str, Any]) -> list[str]:
    protocol = permission.get("IpProtocol", "")
    if protocol == "-1":
        return ["all protocols"]
    if protocol != "tcp":
        return []
    start, end = permission.get("FromPort"), permission.get("ToPort")
    if start is None or end is None:
        return []
    return [f"{name}:{port}" for port, name in SENSITIVE_PORTS.items() if start <= port <= end]


def public_sources(permission: dict[str, Any]) -> list[str]:
    sources = [item.get("CidrIp") for item in permission.get("IpRanges", [])]
    sources.extend(item.get("CidrIpv6") for item in permission.get("Ipv6Ranges", []))
    return [source for source in sources if source in PUBLIC_CIDRS]


def referenced_groups(groups: list[dict[str, Any]]) -> set[str]:
    references = set()
    for group in groups:
        for permission in group.get("IpPermissions", []) + group.get("IpPermissionsEgress", []):
            references.update(pair.get("GroupId") for pair in permission.get("UserIdGroupPairs", []) if pair.get("GroupId"))
    return references


def group_has_eni(ec2: Any, group_id: str) -> bool:
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}],
        PaginationConfig={"MaxItems": 1},
    )
    return any(page.get("NetworkInterfaces", []) for page in pages)


def audit_groups(ec2: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    groups = list(paged(ec2, "describe_security_groups", "SecurityGroups"))
    referenced = referenced_groups(groups)
    public_findings: list[dict[str, Any]] = []
    unattached: list[dict[str, Any]] = []
    for group in groups:
        group_id = group["GroupId"]
        for permission in group.get("IpPermissions", []):
            ports = port_matches(permission)
            sources = public_sources(permission)
            if ports and sources:
                public_findings.append(
                    {
                        "security_group": group_id,
                        "name": group.get("GroupName", ""),
                        "vpc_id": group.get("VpcId", ""),
                        "public_sources": sources,
                        "sensitive_ports": ports,
                    }
                )
        attached = group_has_eni(ec2, group_id)
        is_default = group.get("GroupName") == "default"
        if not attached and not is_default:
            unattached.append(
                {
                    "security_group": group_id,
                    "name": group.get("GroupName", ""),
                    "vpc_id": group.get("VpcId", ""),
                    "referenced_by_other_group": group_id in referenced,
                    "orphan_candidate": group_id not in referenced,
                }
            )
    return public_findings, unattached


def available_enis(ec2: Any) -> list[dict[str, Any]]:
    findings = []
    for eni in paged(ec2, "describe_network_interfaces", "NetworkInterfaces", Filters=[{"Name": "status", "Values": ["available"]}]):
        if eni.get("Attachment"):
            continue
        findings.append(
            {
                "network_interface": eni["NetworkInterfaceId"],
                "vpc_id": eni.get("VpcId", ""),
                "subnet_id": eni.get("SubnetId", ""),
                "private_ip": eni.get("PrivateIpAddress", ""),
                "description": eni.get("Description", ""),
                "security_groups": [group["GroupId"] for group in eni.get("Groups", [])],
            }
        )
    return findings


def print_table(public_findings: list[dict[str, Any]], unattached: list[dict[str, Any]], enis: list[dict[str, Any]]) -> None:
    print("Network Security Audit")
    print("======================")
    print(f"Public sensitive ingress: {len(public_findings)}")
    print(f"Unattached security groups: {len(unattached)}")
    print(f"Available ENIs: {len(enis)}")
    print()
    print("Public ingress on sensitive ports")
    print("---------------------------------")
    for item in public_findings or [{"security_group": "None", "name": "", "public_sources": [], "sensitive_ports": []}]:
        print(f"{item['security_group']:<22} {item['name']:<24} {','.join(item['public_sources'])} -> {', '.join(item['sensitive_ports'])}")
    print("\nUnattached security groups")
    print("--------------------------")
    for item in unattached or [{"security_group": "None", "name": "", "orphan_candidate": False, "referenced_by_other_group": False}]:
        state = "ORPHAN_CANDIDATE" if item["orphan_candidate"] else "REFERENCED_BY_SG"
        print(f"{item['security_group']:<22} {item['name']:<24} {state}")
    print("\nAvailable ENIs")
    print("--------------")
    for item in enis or [{"network_interface": "None", "vpc_id": "", "subnet_id": "", "private_ip": ""}]:
        print(f"{item['network_interface']:<22} {item['vpc_id']:<22} {item['subnet_id']:<22} {item['private_ip']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only security group and ENI audit.")
    parser.add_argument("--region", required=True, help="AWS region to audit.")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of a table.")
    args = parser.parse_args()
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        print("ERROR: boto3 is required. Install it with: pip install -r requirements.txt", file=sys.stderr)
        return 2
    try:
        ec2 = boto3.Session(region_name=args.region).client("ec2")
        public_findings, unattached = audit_groups(ec2)
        enis = available_enis(ec2)
        report = {"public_sensitive_ingress": public_findings, "unattached_security_groups": unattached, "available_enis": enis}
        if args.json:
            print(json.dumps(report, indent=2, default=str))
        else:
            print_table(public_findings, unattached, enis)
        return 1 if any(report.values()) else 0
    except (BotoCoreError, ClientError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
