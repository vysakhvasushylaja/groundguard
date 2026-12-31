import os
import time

import boto3
from botocore.exceptions import ClientError

TABLE = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])
RETENTION_SECONDS = 90 * 86400
MAX_RAW = 4000


def handler(event, context):
    for record in event.get("Records", []):
        sns = record["Sns"]
        ts = sns["Timestamp"]
        item = {
            "day_key": ts[:10],
            "sk": ts + "#" + sns["MessageId"],
            "status": "NEW",
            "severity": "unknown",
            "topic": sns["TopicArn"].split(":")[-1],
            "subject": (sns.get("Subject") or "")[:200],
            "raw": (sns.get("Message") or "")[:MAX_RAW],
            "created_at": ts,
            "expires_at": int(time.time()) + RETENTION_SECONDS,
        }
        try:
            TABLE.put_item(Item=item, ConditionExpression="attribute_not_exists(sk)")
        except ClientError as err:
            if err.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
    return {"stored": len(event.get("Records", []))}
