#!/usr/bin/env python3
"""
Use Amazon Bedrock to triage CloudWatch or CloudTrail logs.

The script:
  1. Collects recent CloudWatch Logs, CloudTrail Event History, or local log data.
  2. Redacts common secrets before sending log snippets to Bedrock.
  3. Asks Bedrock for likely root cause, evidence, severity, triage steps, and
     safe mitigation recommendations.
  4. Prints the report and can optionally post it to SNS or create an SSM OpsItem.

Requirements:
  pip install boto3

Example CloudWatch Logs:
  python aws_log_bedrock_triage.py \
    --source cloudwatch \
    --region us-east-1 \
    --log-group /aws/lambda/orders-api \
    --start 2026-06-18T12:00:00Z \
    --end 2026-06-18T13:00:00Z \
    --service-name orders-api

Example CloudTrail Event History:
  python aws_log_bedrock_triage.py \
    --source cloudtrail \
    --region us-east-1 \
    --start 2026-06-18T12:00:00Z \
    --end 2026-06-18T13:00:00Z \
    --service-name production-account

Example local exported log file:
  python aws_log_bedrock_triage.py \
    --source file \
    --file incident_logs.json \
    --region us-east-1 \
    --service-name checkout

Optional posting:
  --sns-topic-arn arn:aws:sns:us-east-1:123456789012:incident-triage
  --create-opsitem

Important:
  This script does not execute infrastructure-changing remediation. It posts
  mitigation recommendations and triage steps. Keep destructive remediation
  behind human approval or a separately audited runbook.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


DEFAULT_MODEL_ID = os.environ.get("BEDROCK_MODEL_ID", "anthropic.claude-3-5-sonnet-20241022-v2:0")
SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ASIA[0-9A-Z]{16}"),
    re.compile(r"(?i)(password|passwd|token|secret|api[_-]?key|authorization)\s*[=:]\s*['\"]?[^,'\"\s}]+"),
    re.compile(r"(?i)(bearer)\s+[a-z0-9._~+/\-=]+"),
]


def parse_timestamp(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def redact(text: str) -> str:
    redacted = text
    for pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)
    return redacted


def compact_json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), default=str)


def load_local_events(path: Path, max_events: int) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="replace")

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return [redact(line.strip()) for line in text.splitlines() if line.strip()][:max_events]

    if isinstance(parsed, dict):
        if isinstance(parsed.get("Records"), list):
            records = parsed["Records"]
        elif isinstance(parsed.get("events"), list):
            records = parsed["events"]
        elif isinstance(parsed.get("logEvents"), list):
            records = parsed["logEvents"]
        else:
            records = [parsed]
    elif isinstance(parsed, list):
        records = parsed
    else:
        records = [parsed]

    return [redact(compact_json(record)) for record in records[:max_events]]


def fetch_cloudwatch_events(
    logs_client: Any,
    log_group: str,
    start: datetime,
    end: datetime,
    filter_pattern: str,
    max_events: int,
) -> list[str]:
    kwargs: dict[str, Any] = {
        "logGroupName": log_group,
        "startTime": int(start.timestamp() * 1000),
        "endTime": int(end.timestamp() * 1000),
        "limit": min(max_events, 10000),
    }
    if filter_pattern:
        kwargs["filterPattern"] = filter_pattern

    events: list[str] = []
    paginator = logs_client.get_paginator("filter_log_events")
    for page in paginator.paginate(**kwargs):
        for event in page.get("events", []):
            message = event.get("message", "")
            timestamp = event.get("timestamp", "")
            stream = event.get("logStreamName", "")
            events.append(redact(f"{timestamp} {stream} {message}".strip()))
            if len(events) >= max_events:
                return events
    return events


def fetch_cloudtrail_events(
    cloudtrail_client: Any,
    start: datetime,
    end: datetime,
    max_events: int,
    lookup_attribute_key: str | None,
    lookup_attribute_value: str | None,
) -> list[str]:
    kwargs: dict[str, Any] = {
        "StartTime": start,
        "EndTime": end,
        "MaxResults": 50,
    }
    if lookup_attribute_key and lookup_attribute_value:
        kwargs["LookupAttributes"] = [
            {"AttributeKey": lookup_attribute_key, "AttributeValue": lookup_attribute_value}
        ]

    events: list[str] = []
    paginator = cloudtrail_client.get_paginator("lookup_events")
    for page in paginator.paginate(**kwargs):
        for event in page.get("Events", []):
            event_summary = {
                "EventTime": event.get("EventTime"),
                "EventName": event.get("EventName"),
                "EventSource": event.get("EventSource"),
                "Username": event.get("Username"),
                "Resources": event.get("Resources"),
                "CloudTrailEvent": event.get("CloudTrailEvent"),
            }
            events.append(redact(compact_json(event_summary)))
            if len(events) >= max_events:
                return events
    return events


def build_prompt(
    service_name: str,
    source: str,
    start: str | None,
    end: str | None,
    events: list[str],
) -> str:
    joined_events = "\n".join(f"{index + 1}. {event}" for index, event in enumerate(events))
    return f"""
You are an AWS incident-response assistant. Analyze the following {source} logs.

Service or scope: {service_name}
Window start: {start or "not provided"}
Window end: {end or "not provided"}

Return a concise incident report with these sections:
1. Summary
2. Most likely root cause
3. Evidence from logs
4. Severity and customer impact
5. Immediate triage steps
6. Safe mitigation recommendations
7. Follow-up prevention items
8. Confidence level and what data would improve confidence

Rules:
- Do not invent facts that are not supported by the logs.
- If evidence is insufficient, say so clearly.
- Prefer safe, reversible mitigations.
- Call out any actions that require human approval.

Logs:
{joined_events}
""".strip()


def call_bedrock(bedrock_client: Any, model_id: str, prompt: str, max_tokens: int) -> str:
    response = bedrock_client.converse(
        modelId=model_id,
        messages=[
            {
                "role": "user",
                "content": [{"text": prompt}],
            }
        ],
        inferenceConfig={
            "maxTokens": max_tokens,
            "temperature": 0.1,
        },
    )
    output = response.get("output", {}).get("message", {}).get("content", [])
    return "\n".join(part.get("text", "") for part in output if "text" in part).strip()


def publish_to_sns(sns_client: Any, topic_arn: str, subject: str, message: str) -> None:
    sns_client.publish(
        TopicArn=topic_arn,
        Subject=subject[:100],
        Message=message,
    )


def create_opsitem(ssm_client: Any, title: str, report: str, severity: str) -> str:
    response = ssm_client.create_ops_item(
        Title=title[:1024],
        Description=report[:10240],
        Source="aws-log-bedrock-triage",
        Category="Availability",
        Severity=severity,
    )
    return response["OpsItemId"]


def collect_events(args: argparse.Namespace, session: Any) -> list[str]:
    if args.source == "file":
        if not args.file:
            raise ValueError("--file is required when --source file")
        return load_local_events(args.file, args.max_events)

    if not args.start or not args.end:
        raise ValueError("--start and --end are required for AWS log sources")

    start = parse_timestamp(args.start)
    end = parse_timestamp(args.end)
    if start >= end:
        raise ValueError("--start must be before --end")

    if args.source == "cloudwatch":
        if not args.log_group:
            raise ValueError("--log-group is required when --source cloudwatch")
        logs_client = session.client("logs")
        return fetch_cloudwatch_events(
            logs_client=logs_client,
            log_group=args.log_group,
            start=start,
            end=end,
            filter_pattern=args.filter_pattern,
            max_events=args.max_events,
        )

    if args.source == "cloudtrail":
        cloudtrail_client = session.client("cloudtrail")
        return fetch_cloudtrail_events(
            cloudtrail_client=cloudtrail_client,
            start=start,
            end=end,
            max_events=args.max_events,
            lookup_attribute_key=args.lookup_attribute_key,
            lookup_attribute_value=args.lookup_attribute_value,
        )

    raise ValueError(f"unknown source: {args.source}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Use Amazon Bedrock to triage CloudWatch or CloudTrail logs and post mitigation guidance."
    )
    parser.add_argument("--source", choices=("cloudwatch", "cloudtrail", "file"), required=True)
    parser.add_argument("--region", required=True, help="AWS region for Bedrock and AWS APIs.")
    parser.add_argument("--model-id", default=DEFAULT_MODEL_ID, help="Amazon Bedrock model ID.")
    parser.add_argument("--service-name", default="unknown-service", help="Service, app, or account scope.")
    parser.add_argument("--start", help="Window start timestamp, ISO-8601, for AWS sources.")
    parser.add_argument("--end", help="Window end timestamp, ISO-8601, for AWS sources.")
    parser.add_argument("--max-events", type=int, default=200, help="Maximum log events to send to Bedrock.")
    parser.add_argument("--max-tokens", type=int, default=1800, help="Maximum Bedrock output tokens.")

    parser.add_argument("--file", type=Path, help="Local JSON, JSONL, or text log file.")
    parser.add_argument("--log-group", help="CloudWatch log group name.")
    parser.add_argument("--filter-pattern", default="", help="Optional CloudWatch Logs filter pattern.")
    parser.add_argument("--lookup-attribute-key", help="Optional CloudTrail LookupEvents attribute key.")
    parser.add_argument("--lookup-attribute-value", help="Optional CloudTrail LookupEvents attribute value.")

    parser.add_argument("--sns-topic-arn", help="Optional SNS topic ARN for posting the report.")
    parser.add_argument("--create-opsitem", action="store_true", help="Create an SSM OpsItem with the report.")
    parser.add_argument("--opsitem-severity", default="3", choices=("1", "2", "3", "4"), help="SSM OpsItem severity.")
    parser.add_argument("--incident-title", default="Automated AWS log triage", help="Report/OpsItem title.")
    return parser


def main() -> int:
    args = build_parser().parse_args()

    if args.max_events < 1:
        print("ERROR: --max-events must be at least 1", file=sys.stderr)
        return 2

    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        print("ERROR: boto3 is required. Install it with: pip install boto3", file=sys.stderr)
        return 2

    try:
        session = boto3.Session(region_name=args.region)
        events = collect_events(args, session)
        if not events:
            print("No log events found for the requested input/window.")
            return 0

        prompt = build_prompt(
            service_name=args.service_name,
            source=args.source,
            start=args.start,
            end=args.end,
            events=events,
        )
        bedrock_client = session.client("bedrock-runtime")
        report = call_bedrock(
            bedrock_client=bedrock_client,
            model_id=args.model_id,
            prompt=prompt,
            max_tokens=args.max_tokens,
        )

        title = f"{args.incident_title}: {args.service_name}"
        print(report)

        if args.sns_topic_arn:
            sns_client = session.client("sns")
            publish_to_sns(sns_client, args.sns_topic_arn, title, report)
            print(f"\nPosted report to SNS topic: {args.sns_topic_arn}")

        if args.create_opsitem:
            ssm_client = session.client("ssm")
            opsitem_id = create_opsitem(ssm_client, title, report, args.opsitem_severity)
            print(f"Created SSM OpsItem: {opsitem_id}")

        return 0

    except (BotoCoreError, ClientError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
