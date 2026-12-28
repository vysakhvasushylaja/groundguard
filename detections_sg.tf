resource "aws_cloudwatch_event_rule" "sg_open_to_world" {
  name        = "groundguard-sg-open-to-world"
  description = "Security group ingress opened to 0.0.0.0/0 (T1562.007)"
  event_pattern = jsonencode({
    source        = ["aws.ec2"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ec2.amazonaws.com"]
      eventName   = ["AuthorizeSecurityGroupIngress"]
      requestParameters = {
        ipPermissions = {
          items = {
            ipRanges = {
              items = {
                cidrIp = ["0.0.0.0/0"]
              }
            }
          }
        }
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "sg_open_to_world_to_sns" {
  rule = aws_cloudwatch_event_rule.sg_open_to_world.name
  arn  = aws_sns_topic.alerts.arn
  input_transformer {
    input_paths = {
      event = "$.detail.eventName"
      group = "$.detail.requestParameters.groupId"
      who   = "$.detail.userIdentity.arn"
      ip    = "$.detail.sourceIPAddress"
      time  = "$.detail.eventTime"
    }
    input_template = "\"GroundGuard ALERT (sg-open-to-world): <event> on <group> by <who> from <ip> at <time>\""
  }
}
