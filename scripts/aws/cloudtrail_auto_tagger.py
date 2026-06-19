#!/usr/bin/env python3
"""
Automatically tag newly provisioned AWS resources from CloudTrail events.

Designed for AWS Lambda triggered by EventBridge rules that match CloudTrail
management events such as RunInstances, CreateBucket, CreateFunction, etc.

Default tags are configured with environment variables:
  OWNER_TAG_VALUE=platform-team
  COST_CENTER_TAG_VALUE=engineering
  ENVIRONMENT_TAG_VALUE=unknown

The script also adds:
  CreatedBy     IAM principal ARN or user name from CloudTrail
  CreatedVia    CloudTrail event name
  CreatedAt     CloudTrail event time

Example EventBridge rule pattern:
{
  "source": ["aws.ec2", "aws.s3", "aws.lambda", "aws.rds", "aws.dynamodb", "aws.sqs", "aws.sns"],
  "detail-type": ["AWS API Call via CloudTrail"],
  "detail": {
    "eventName": [
      "RunInstances",
      "CreateVolume",
      "CreateBucket",
      "CreateFunction20150331",
      "CreateDBInstance",
      "CreateTable",
      "CreateQueue",
      "CreateTopic"
    ]
  }
}

Minimum IAM permissions depend on the services you tag. Common examples:
  ec2:CreateTags
  ec2:DescribeInstances
  s3:GetBucketTagging
  s3:PutBucketTagging
  lambda:TagResource
  rds:AddTagsToResource
  dynamodb:TagResource
  sqs:GetQueueUrl
  sqs:TagQueue
  sns:TagResource
  tag:TagResources
"""

from __future__ import annotations

import argparse
import json
import os
from typing import Any


TAG_KEYS = {
    "owner": os.environ.get("OWNER_TAG_KEY", "Owner"),
    "cost_center": os.environ.get("COST_CENTER_TAG_KEY", "CostCenter"),
    "environment": os.environ.get("ENVIRONMENT_TAG_KEY", "Environment"),
    "created_by": os.environ.get("CREATED_BY_TAG_KEY", "CreatedBy"),
    "created_via": os.environ.get("CREATED_VIA_TAG_KEY", "CreatedVia"),
    "created_at": os.environ.get("CREATED_AT_TAG_KEY", "CreatedAt"),
}


def get_detail(event: dict[str, Any]) -> dict[str, Any]:
    return event.get("detail", event)


def get_region(event: dict[str, Any]) -> str:
    detail = get_detail(event)
    return event.get("region") or detail.get("awsRegion") or os.environ.get("AWS_REGION", "us-east-1")


def get_account_id(event: dict[str, Any]) -> str:
    detail = get_detail(event)
    return event.get("account") or detail.get("recipientAccountId") or ""


def get_created_by(detail: dict[str, Any]) -> str:
    identity = detail.get("userIdentity", {})
    return (
        identity.get("arn")
        or identity.get("userName")
        or identity.get("principalId")
        or identity.get("type")
        or "unknown"
    )


def build_tags(detail: dict[str, Any]) -> dict[str, str]:
    return {
        TAG_KEYS["owner"]: os.environ.get("OWNER_TAG_VALUE", "unknown"),
        TAG_KEYS["cost_center"]: os.environ.get("COST_CENTER_TAG_VALUE", "unknown"),
        TAG_KEYS["environment"]: os.environ.get("ENVIRONMENT_TAG_VALUE", "unknown"),
        TAG_KEYS["created_by"]: get_created_by(detail),
        TAG_KEYS["created_via"]: detail.get("eventName", "unknown"),
        TAG_KEYS["created_at"]: detail.get("eventTime", "unknown"),
    }


def boto3_client(service: str, region: str) -> Any:
    import boto3

    return boto3.client(service, region_name=region)


def tag_ec2_instances(instance_ids: list[str], tags: dict[str, str], region: str) -> list[str]:
    if not instance_ids:
        return []

    ec2 = boto3_client("ec2", region)
    ec2.create_tags(
        Resources=instance_ids,
        Tags=[{"Key": key, "Value": value} for key, value in tags.items()],
    )
    return instance_ids


def tag_ec2_volume(volume_id: str, tags: dict[str, str], region: str) -> list[str]:
    return tag_ec2_instances([volume_id], tags, region)


def tag_s3_bucket(bucket_name: str, tags: dict[str, str], region: str) -> list[str]:
    from botocore.exceptions import ClientError

    s3 = boto3_client("s3", region)

    existing_tags = []
    try:
        response = s3.get_bucket_tagging(Bucket=bucket_name)
        existing_tags = response.get("TagSet", [])
    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code")
        if error_code not in {"NoSuchTagSet", "NoSuchTagSetError"}:
            raise

    merged = {item["Key"]: item["Value"] for item in existing_tags}
    merged.update(tags)

    s3.put_bucket_tagging(
        Bucket=bucket_name,
        Tagging={"TagSet": [{"Key": key, "Value": value} for key, value in merged.items()]},
    )
    return [bucket_name]


def tag_lambda_function(function_arn: str, tags: dict[str, str], region: str) -> list[str]:
    client = boto3_client("lambda", region)
    client.tag_resource(Resource=function_arn, Tags=tags)
    return [function_arn]


def tag_rds_resource(resource_arn: str, tags: dict[str, str], region: str) -> list[str]:
    client = boto3_client("rds", region)
    client.add_tags_to_resource(
        ResourceName=resource_arn,
        Tags=[{"Key": key, "Value": value} for key, value in tags.items()],
    )
    return [resource_arn]


def tag_dynamodb_table(table_arn: str, tags: dict[str, str], region: str) -> list[str]:
    client = boto3_client("dynamodb", region)
    client.tag_resource(
        ResourceArn=table_arn,
        Tags=[{"Key": key, "Value": value} for key, value in tags.items()],
    )
    return [table_arn]


def tag_sqs_queue(queue_name: str, tags: dict[str, str], region: str, account_id: str) -> list[str]:
    client = boto3_client("sqs", region)
    kwargs = {"QueueName": queue_name}
    if account_id:
        kwargs["QueueOwnerAWSAccountId"] = account_id
    response = client.get_queue_url(**kwargs)
    queue_url = response["QueueUrl"]
    client.tag_queue(QueueUrl=queue_url, Tags=tags)
    return [queue_url]


def tag_sns_topic(topic_arn: str, tags: dict[str, str], region: str) -> list[str]:
    client = boto3_client("sns", region)
    client.tag_resource(
        ResourceArn=topic_arn,
        Tags=[{"Key": key, "Value": value} for key, value in tags.items()],
    )
    return [topic_arn]


def tag_arns_with_resource_groups(arns: list[str], tags: dict[str, str], region: str) -> list[str]:
    if not arns:
        return []

    client = boto3_client("resourcegroupstaggingapi", region)
    tagged: list[str] = []
    for index in range(0, len(arns), 20):
        batch = arns[index : index + 20]
        response = client.tag_resources(ResourceARNList=batch, Tags=tags)
        failed = response.get("FailedResourcesMap", {})
        tagged.extend([arn for arn in batch if arn not in failed])
        for arn, failure in failed.items():
            print(f"WARNING: failed to tag {arn}: {failure}")
    return tagged


def extract_arns_from_event(detail: dict[str, Any]) -> list[str]:
    arns = []
    for resource in detail.get("resources", []):
        arn = resource.get("ARN") or resource.get("arn")
        if arn:
            arns.append(arn)
    return arns


def handle_run_instances(detail: dict[str, Any], tags: dict[str, str], region: str) -> list[str]:
    instances = (
        detail.get("responseElements", {})
        .get("instancesSet", {})
        .get("items", [])
    )
    instance_ids = [item["instanceId"] for item in instances if item.get("instanceId")]
    return tag_ec2_instances(instance_ids, tags, region)


def handle_create_volume(detail: dict[str, Any], tags: dict[str, str], region: str) -> list[str]:
    volume_id = detail.get("responseElements", {}).get("volumeId")
    return tag_ec2_volume(volume_id, tags, region) if volume_id else []


def handle_create_bucket(detail: dict[str, Any], tags: dict[str, str], region: str) -> list[str]:
    bucket_name = detail.get("requestParameters", {}).get("bucketName")
    return tag_s3_bucket(bucket_name, tags, region) if bucket_name else []


def handle_create_function(detail: dict[str, Any], tags: dict[str, str], region: str) -> list[str]:
    response = detail.get("responseElements", {})
    function_arn = response.get("functionArn") or response.get("FunctionArn")
    return tag_lambda_function(function_arn, tags, region) if function_arn else []


def handle_create_db_instance(detail: dict[str, Any], tags: dict[str, str], region: str) -> list[str]:
    db_arn = (
        detail.get("responseElements", {})
        .get("dBInstanceArn")
    )
    return tag_rds_resource(db_arn, tags, region) if db_arn else []


def handle_create_table(detail: dict[str, Any], tags: dict[str, str], region: str) -> list[str]:
    table_arn = (
        detail.get("responseElements", {})
        .get("tableDescription", {})
        .get("tableArn")
    )
    return tag_dynamodb_table(table_arn, tags, region) if table_arn else []


def handle_create_queue(detail: dict[str, Any], tags: dict[str, str], region: str, account_id: str) -> list[str]:
    queue_name = detail.get("requestParameters", {}).get("queueName")
    return tag_sqs_queue(queue_name, tags, region, account_id) if queue_name else []


def handle_create_topic(detail: dict[str, Any], tags: dict[str, str], region: str) -> list[str]:
    topic_arn = detail.get("responseElements", {}).get("topicArn")
    return tag_sns_topic(topic_arn, tags, region) if topic_arn else []


def tag_created_resources(event: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
    detail = get_detail(event)
    event_name = detail.get("eventName", "")
    region = get_region(event)
    account_id = get_account_id(event)
    tags = build_tags(detail)

    if dry_run:
        return {
            "dry_run": True,
            "event_name": event_name,
            "region": region,
            "tags": tags,
            "message": "Dry run requested; no resources were tagged.",
        }

    tagged_resources: list[str] = []

    if event_name == "RunInstances":
        tagged_resources = handle_run_instances(detail, tags, region)
    elif event_name == "CreateVolume":
        tagged_resources = handle_create_volume(detail, tags, region)
    elif event_name == "CreateBucket":
        tagged_resources = handle_create_bucket(detail, tags, region)
    elif event_name in {"CreateFunction", "CreateFunction20150331"}:
        tagged_resources = handle_create_function(detail, tags, region)
    elif event_name == "CreateDBInstance":
        tagged_resources = handle_create_db_instance(detail, tags, region)
    elif event_name == "CreateTable":
        tagged_resources = handle_create_table(detail, tags, region)
    elif event_name == "CreateQueue":
        tagged_resources = handle_create_queue(detail, tags, region, account_id)
    elif event_name == "CreateTopic":
        tagged_resources = handle_create_topic(detail, tags, region)
    else:
        tagged_resources = tag_arns_with_resource_groups(extract_arns_from_event(detail), tags, region)

    return {
        "dry_run": False,
        "event_name": event_name,
        "region": region,
        "tagged_count": len(tagged_resources),
        "tagged_resources": tagged_resources,
        "tags": tags,
    }


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """
    AWS Lambda entry point.
    """
    print(json.dumps({"received_event_name": get_detail(event).get("eventName")}))
    result = tag_created_resources(event, dry_run=False)
    print(json.dumps(result, default=str))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Tag resources created by a CloudTrail event JSON payload.")
    parser.add_argument("event_file", help="Path to a CloudTrail/EventBridge event JSON file.")
    parser.add_argument("--dry-run", action="store_true", help="Parse event and build tags without calling AWS.")
    args = parser.parse_args()

    with open(args.event_file, "r", encoding="utf-8") as handle:
        event = json.load(handle)

    result = tag_created_resources(event, dry_run=args.dry_run)
    print(json.dumps(result, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
