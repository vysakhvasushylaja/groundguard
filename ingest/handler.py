"""GroundGuard ingest Lambda (Function URL): verifies HMAC and replay, alerts via SNS."""
import base64
import json
import os
import time

import boto3
from botocore.exceptions import ClientError

from verifier import check

TABLE = os.environ["TABLE"]
TOPIC_ARN = os.environ["TOPIC_ARN"]
KEY_PREFIX = os.environ["KEY_PREFIX"]
NODES = [n for n in os.environ["NODES"].split(",") if n]
ALERT_WINDOW_S = 60

ddb = boto3.client("dynamodb")
sns = boto3.client("sns")
ssm = boto3.client("ssm")

KEYS = {}
for _node in NODES:
    _value = ssm.get_parameter(Name=KEY_PREFIX + _node, WithDecryption=True)
    KEYS[_node] = _value["Parameter"]["Value"].encode()


def conditional_update(key, expr, cond, values):
    """True if the update was applied, False if the condition failed."""
    try:
        ddb.update_item(
            TableName=TABLE,
            Key={"node_id": {"S": key}},
            UpdateExpression=expr,
            ConditionExpression=cond,
            ExpressionAttributeValues=values,
        )
        return True
    except ClientError as err:
        if err.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def alert(node, reason, source_ip):
    """At most one alert per node and reason per ALERT_WINDOW_S seconds."""
    now = int(time.time())
    fresh = conditional_update(
        f"ALERT#{node}#{reason}",
        "SET last_alert = :n",
        "attribute_not_exists(last_alert) OR last_alert < :c",
        {":n": {"N": str(now)}, ":c": {"N": str(now - ALERT_WINDOW_S)}},
    )
    if fresh:
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
        sns.publish(
            TopicArn=TOPIC_ARN,
            Subject="GroundGuard ALERT (ingest)",
            Message=f"GroundGuard ALERT (ingest-{reason}): node {node} from {source_ip} at {stamp}",
        )


def parse_body(event):
    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        body = base64.b64decode(body).decode("utf-8", "replace")
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        return None


def lambda_handler(event, context):
    source_ip = event.get("requestContext", {}).get("http", {}).get("sourceIp", "unknown")
    message = parse_body(event)
    ok, reason = check(message, KEYS, {})

    node = None
    if isinstance(message, dict) and isinstance(message.get("packet"), dict):
        node = message["packet"].get("node_id")
    known = isinstance(node, str) and node in KEYS

    if ok:
        seq = message["packet"]["sequence_number"]
        accepted = conditional_update(
            node,
            "SET last_seq = :s",
            "attribute_not_exists(last_seq) OR last_seq < :s",
            {":s": {"N": str(seq)}},
        )
        if not accepted:
            ok, reason = False, "replay"

    print(json.dumps({"event": "ingest", "ok": ok, "reason": reason,
                      "node": node if known else None, "ip": source_ip}))
    if not ok and reason in ("bad_hmac", "replay") and known:
        alert(node, reason, source_ip)

    return {
        "statusCode": 200 if ok else 403,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({"accepted": ok}),
    }
