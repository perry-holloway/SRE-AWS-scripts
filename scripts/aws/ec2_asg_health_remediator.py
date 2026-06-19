#!/usr/bin/env python3
"""
Check EC2 instance health in an Auto Scaling Group and replace failing instances.

What it does:
  1. Finds instances in the target Auto Scaling Group.
  2. Queries EC2 instance status checks.
  3. Flags instances where EC2 system or instance reachability checks failed.
  4. In dry-run mode, prints what would be terminated.
  5. With --execute, terminates unhealthy instances through Auto Scaling with
     ShouldDecrementDesiredCapacity=False so the ASG launches replacements.

Requirements:
  pip install boto3

AWS permissions typically needed:
  autoscaling:DescribeAutoScalingGroups
  autoscaling:TerminateInstanceInAutoScalingGroup
  ec2:DescribeInstanceStatus
  ec2:DescribeInstances

Examples:
  python ec2_asg_health_remediator.py --asg-name my-api-asg --region us-east-1
  python ec2_asg_health_remediator.py --asg-name my-api-asg --region us-east-1 --execute
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from typing import Any


FAILING_STATES = {"impaired", "insufficient-data"}


@dataclass
class InstanceHealth:
    instance_id: str
    lifecycle_state: str
    protected_from_scale_in: bool
    instance_status: str
    system_status: str
    state: str

    @property
    def failing(self) -> bool:
        if self.state not in {"pending", "running"}:
            return False
        return self.instance_status in FAILING_STATES or self.system_status in FAILING_STATES

    @property
    def reason(self) -> str:
        reasons = []
        if self.instance_status in FAILING_STATES:
            reasons.append(f"instance_status={self.instance_status}")
        if self.system_status in FAILING_STATES:
            reasons.append(f"system_status={self.system_status}")
        return ", ".join(reasons) if reasons else "healthy"


def chunked(values: list[str], size: int) -> list[list[str]]:
    return [values[index : index + size] for index in range(0, len(values), size)]


def get_asg_instances(asg_client: Any, asg_name: str) -> list[dict[str, Any]]:
    response = asg_client.describe_auto_scaling_groups(AutoScalingGroupNames=[asg_name])
    groups = response.get("AutoScalingGroups", [])
    if not groups:
        raise ValueError(f"Auto Scaling Group not found: {asg_name}")
    return groups[0].get("Instances", [])


def get_ec2_statuses(ec2_client: Any, instance_ids: list[str]) -> dict[str, dict[str, str]]:
    statuses: dict[str, dict[str, str]] = {}

    for batch in chunked(instance_ids, 100):
        paginator = ec2_client.get_paginator("describe_instance_status")
        for page in paginator.paginate(InstanceIds=batch, IncludeAllInstances=True):
            for item in page.get("InstanceStatuses", []):
                instance_id = item["InstanceId"]
                statuses[instance_id] = {
                    "instance_status": item.get("InstanceStatus", {}).get("Status", "unknown"),
                    "system_status": item.get("SystemStatus", {}).get("Status", "unknown"),
                    "state": item.get("InstanceState", {}).get("Name", "unknown"),
                }

    return statuses


def build_health_report(asg_instances: list[dict[str, Any]], ec2_statuses: dict[str, dict[str, str]]) -> list[InstanceHealth]:
    report = []

    for instance in asg_instances:
        instance_id = instance["InstanceId"]
        status = ec2_statuses.get(instance_id, {})
        report.append(
            InstanceHealth(
                instance_id=instance_id,
                lifecycle_state=instance.get("LifecycleState", "unknown"),
                protected_from_scale_in=bool(instance.get("ProtectedFromScaleIn", False)),
                instance_status=status.get("instance_status", "unknown"),
                system_status=status.get("system_status", "unknown"),
                state=status.get("state", "unknown"),
            )
        )

    return report


def terminate_for_replacement(asg_client: Any, instance_id: str) -> None:
    asg_client.terminate_instance_in_auto_scaling_group(
        InstanceId=instance_id,
        ShouldDecrementDesiredCapacity=False,
    )


def print_report(report: list[InstanceHealth], execute: bool) -> None:
    print("EC2 ASG Health Report")
    print("=====================")
    print(f"{'InstanceId':<22} {'EC2 State':<12} {'Instance':<17} {'System':<17} {'Action'}")
    print("-" * 88)

    for item in report:
        if item.failing:
            action = "TERMINATED" if execute else "WOULD_TERMINATE"
            if item.protected_from_scale_in:
                action = "SKIP_PROTECTED"
        else:
            action = "OK"

        print(
            f"{item.instance_id:<22} "
            f"{item.state:<12} "
            f"{item.instance_status:<17} "
            f"{item.system_status:<17} "
            f"{action}"
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Find EC2 instances failing health checks in an ASG and optionally replace them."
    )
    parser.add_argument("--asg-name", required=True, help="Auto Scaling Group name.")
    parser.add_argument("--region", required=True, help="AWS region, for example us-east-1.")
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Actually terminate failing instances. Without this flag, the script is dry-run only.",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()

    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        print("ERROR: boto3 is required. Install it with: pip install boto3", file=sys.stderr)
        return 2

    try:
        session = boto3.Session(region_name=args.region)
        asg_client = session.client("autoscaling")
        ec2_client = session.client("ec2")

        asg_instances = get_asg_instances(asg_client, args.asg_name)
        instance_ids = [instance["InstanceId"] for instance in asg_instances]
        if not instance_ids:
            print(f"No instances found in ASG: {args.asg_name}")
            return 0

        ec2_statuses = get_ec2_statuses(ec2_client, instance_ids)
        report = build_health_report(asg_instances, ec2_statuses)
        failing = [item for item in report if item.failing and not item.protected_from_scale_in]

        if args.execute:
            for item in failing:
                terminate_for_replacement(asg_client, item.instance_id)

        print_report(report, execute=args.execute)
        print()
        print(f"Failing instances found: {len([item for item in report if item.failing])}")
        print(f"Replacement actions run: {len(failing) if args.execute else 0}")

        if not args.execute and failing:
            print("Dry run only. Re-run with --execute to terminate and replace failing instances.")

        return 1 if failing else 0

    except (BotoCoreError, ClientError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
