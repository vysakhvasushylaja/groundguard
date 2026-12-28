locals {
  monitor_rules = {
    rule-name = {
      path = "$.detail.requestParameters.name"
      detail = {
        eventSource       = ["events.amazonaws.com"]
        eventName         = ["DisableRule", "DeleteRule"]
        requestParameters = { name = [{ prefix = "groundguard-" }] }
      }
    }
    rule-targets = {
      path = "$.detail.requestParameters.rule"
      detail = {
        eventSource       = ["events.amazonaws.com"]
        eventName         = ["RemoveTargets"]
        requestParameters = { rule = [{ prefix = "groundguard-" }] }
      }
    }
    sns-topic = {
      path = "$.detail.requestParameters.topicArn"
      detail = {
        eventSource       = ["sns.amazonaws.com"]
        eventName         = ["SetTopicAttributes", "DeleteTopic"]
        requestParameters = { topicArn = [{ wildcard = "arn:aws:sns:eu-west-2:*:groundguard-*" }] }
      }
    }
  }
}

resource "aws_sns_topic" "watchdog" {
  name = "groundguard-watchdog"
}

resource "aws_sns_topic_subscription" "watchdog_email" {
  topic_arn = aws_sns_topic.watchdog.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_sns_topic_policy" "watchdog" {
  arn = aws_sns_topic.watchdog.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowMonitorRulesPublish"
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.watchdog.arn
      Condition = { ArnLike = { "aws:SourceArn" = "arn:aws:events:eu-west-2:*:rule/groundguard-monitor-*" } }
    }]
  })
}

resource "aws_cloudwatch_event_rule" "monitor" {
  for_each    = local.monitor_rules
  name        = "groundguard-monitor-${each.key}"
  description = "Tampering with GroundGuard's own alerting path (T1562.008)"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail        = each.value.detail
  })
}

resource "aws_cloudwatch_event_target" "monitor_to_alerts" {
  for_each  = local.monitor_rules
  rule      = aws_cloudwatch_event_rule.monitor[each.key].name
  target_id = "to-alerts"
  arn       = aws_sns_topic.alerts.arn
  input_transformer {
    input_paths = {
      event = "$.detail.eventName"
      res   = each.value.path
      who   = "$.detail.userIdentity.arn"
      ip    = "$.detail.sourceIPAddress"
      time  = "$.detail.eventTime"
    }
    input_template = "\"GroundGuard ALERT (alert-path-tampering): <event> on <res> by <who> from <ip> at <time>\""
  }
}

resource "aws_cloudwatch_event_target" "monitor_to_watchdog" {
  for_each  = local.monitor_rules
  rule      = aws_cloudwatch_event_rule.monitor[each.key].name
  target_id = "to-watchdog"
  arn       = aws_sns_topic.watchdog.arn
  input_transformer {
    input_paths = {
      event = "$.detail.eventName"
      res   = each.value.path
      who   = "$.detail.userIdentity.arn"
      ip    = "$.detail.sourceIPAddress"
      time  = "$.detail.eventTime"
    }
    input_template = "\"GroundGuard WATCHDOG (alert-path-tampering): <event> on <res> by <who> from <ip> at <time>\""
  }
}
