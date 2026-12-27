variable "alert_email" {
  type        = string
  description = "Email address that receives GroundGuard alerts"
}

resource "aws_sns_topic" "alerts" {
  name = "groundguard-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

data "aws_iam_policy_document" "alerts_topic" {
  statement {
    sid       = "AllowEventBridgePublish"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_sns_topic_policy" "alerts" {
  arn    = aws_sns_topic.alerts.arn
  policy = data.aws_iam_policy_document.alerts_topic.json
}

# Detection-as-code: one entry = one rule
locals {
  detections = {
    cloudtrail-tampering = {
      description = "CloudTrail logging stopped, trail deleted or changed (T1562.008)"
      pattern = jsonencode({
        source        = ["aws.cloudtrail"]
        "detail-type" = ["AWS API Call via CloudTrail"]
        detail = {
          eventSource = ["cloudtrail.amazonaws.com"]
          eventName   = ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"]
        }
      })
    }
    log-bucket-tampering = {
      description = "Log bucket policy or public access block changed (T1562.008)"
      pattern = jsonencode({
        source        = ["aws.s3"]
        "detail-type" = ["AWS API Call via CloudTrail"]
        detail = {
          eventSource = ["s3.amazonaws.com"]
          eventName = [
            "PutBucketPolicy", "DeleteBucketPolicy",
            "PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock",
            "DeleteBucket"
          ]
          requestParameters = {
            bucketName = [aws_s3_bucket.trail_logs.id]
          }
        }
      })
    }
  }
}

resource "aws_cloudwatch_event_rule" "detection" {
  for_each      = local.detections
  name          = "groundguard-${each.key}"
  description   = each.value.description
  event_pattern = each.value.pattern
}

resource "aws_cloudwatch_event_target" "to_sns" {
  for_each = local.detections
  rule     = aws_cloudwatch_event_rule.detection[each.key].name
  arn      = aws_sns_topic.alerts.arn

  input_transformer {
    input_paths = {
      event = "$.detail.eventName"
      who   = "$.detail.userIdentity.arn"
      ip    = "$.detail.sourceIPAddress"
      time  = "$.detail.eventTime"
    }
    input_template = "\"GroundGuard ALERT (${each.key}): <event> by <who> from <ip> at <time>\""
  }
}
