resource "aws_cloudwatch_event_rule" "s3_public_exposure" {
  name        = "groundguard-s3-public-exposure"
  description = "Any bucket: public access block deleted, or ACL/policy changed (T1530)"

  event_pattern = jsonencode({
    source        = ["aws.s3"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["s3.amazonaws.com"]
      eventName   = ["DeleteBucketPublicAccessBlock", "PutBucketAcl", "PutBucketPolicy"]
    }
  })
}

resource "aws_cloudwatch_event_target" "s3_public_exposure_to_sns" {
  rule = aws_cloudwatch_event_rule.s3_public_exposure.name
  arn  = aws_sns_topic.alerts.arn

  input_transformer {
    input_paths = {
      event  = "$.detail.eventName"
      bucket = "$.detail.requestParameters.bucketName"
      who    = "$.detail.userIdentity.arn"
      ip     = "$.detail.sourceIPAddress"
      time   = "$.detail.eventTime"
    }
    input_template = "\"GroundGuard ALERT (s3-public-exposure): <event> on <bucket> by <who> from <ip> at <time>\""
  }
}
