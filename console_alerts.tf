data "aws_sns_topic" "alerts" {
  name = "groundguard-alerts"
}

resource "aws_dynamodb_table" "console_alerts" {
  name           = "groundguard-console-alerts"
  billing_mode   = "PROVISIONED"
  read_capacity  = 5
  write_capacity = 5
  hash_key       = "day_key"
  range_key      = "sk"

  attribute {
    name = "day_key"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }
}

data "archive_file" "console_writer" {
  type        = "zip"
  source_file = "${path.module}/console/alert_writer.py"
  output_path = "${path.module}/console_writer.zip"
}

data "aws_iam_policy_document" "console_writer_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "console_writer" {
  name               = "groundguard-console-writer"
  assume_role_policy = data.aws_iam_policy_document.console_writer_assume.json
}

data "aws_iam_policy_document" "console_writer" {
  statement {
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.console_alerts.arn]
  }

  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.console_writer.arn}:*"]
  }
}

resource "aws_iam_role_policy" "console_writer" {
  name   = "groundguard-console-writer"
  role   = aws_iam_role.console_writer.id
  policy = data.aws_iam_policy_document.console_writer.json
}

resource "aws_cloudwatch_log_group" "console_writer" {
  name              = "/aws/lambda/groundguard-console-writer"
  retention_in_days = 30
}

resource "aws_lambda_function" "console_writer" {
  function_name    = "groundguard-console-writer"
  role             = aws_iam_role.console_writer.arn
  handler          = "alert_writer.handler"
  runtime          = "python3.12"
  timeout          = 10
  memory_size      = 128
  filename         = data.archive_file.console_writer.output_path
  source_code_hash = data.archive_file.console_writer.output_base64sha256

  environment {
    variables = {
      TABLE_NAME = aws_dynamodb_table.console_alerts.name
    }
  }

  depends_on = [aws_cloudwatch_log_group.console_writer]
}

resource "aws_lambda_permission" "console_writer_sns" {
  statement_id  = "AllowSNSInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.console_writer.function_name
  principal     = "sns.amazonaws.com"
  source_arn    = data.aws_sns_topic.alerts.arn
}

resource "aws_sns_topic_subscription" "console_writer" {
  topic_arn = data.aws_sns_topic.alerts.arn
  protocol  = "lambda"
  endpoint  = aws_lambda_function.console_writer.arn

  depends_on = [aws_lambda_permission.console_writer_sns]
}
