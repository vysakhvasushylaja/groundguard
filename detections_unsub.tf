resource "aws_cloudwatch_event_rule" "monitor_sns_unsubscribe" {
  name        = "groundguard-monitor-sns-unsubscribe"
  description = "Subscription removed from a groundguard SNS topic (MITRE T1562)"

  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["sns.amazonaws.com"]
      eventName   = ["Unsubscribe"]
      requestParameters = {
        subscriptionArn = [{ wildcard = "arn:aws:sns:eu-west-2:*:groundguard-*" }]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "unsubscribe_to_alerts" {
  rule      = aws_cloudwatch_event_rule.monitor_sns_unsubscribe.name
  target_id = "to-alerts"
  arn       = aws_sns_topic.alerts.arn

  input_transformer {
    input_paths = {
      event = "$.detail.eventName"
      sub   = "$.detail.requestParameters.subscriptionArn"
      who   = "$.detail.userIdentity.arn"
      ip    = "$.detail.sourceIPAddress"
      time  = "$.time"
    }
    input_template = "\"GroundGuard ALERT (sns-unsubscribe): <event> of <sub> by <who> from <ip> at <time>\""
  }
}

resource "aws_cloudwatch_event_target" "unsubscribe_to_watchdog" {
  rule      = aws_cloudwatch_event_rule.monitor_sns_unsubscribe.name
  target_id = "to-watchdog"
  arn       = aws_sns_topic.watchdog.arn

  input_transformer {
    input_paths = {
      event = "$.detail.eventName"
      sub   = "$.detail.requestParameters.subscriptionArn"
      who   = "$.detail.userIdentity.arn"
      ip    = "$.detail.sourceIPAddress"
      time  = "$.time"
    }
    input_template = "\"GroundGuard WATCHDOG (sns-unsubscribe): <event> of <sub> by <who> from <ip> at <time>\""
  }
}
