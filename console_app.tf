data "archive_file" "console_app" {
  type        = "zip"
  source_dir  = "${path.module}/console-app/build"
  output_path = "${path.module}/console_app.zip"
}

data "aws_iam_policy_document" "console_app_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "console_app" {
  name               = "groundguard-console-app"
  assume_role_policy = data.aws_iam_policy_document.console_app_assume.json
}

resource "aws_cloudwatch_log_group" "console_app" {
  name              = "/aws/lambda/groundguard-console-app"
  retention_in_days = 30
}

data "aws_iam_policy_document" "console_app" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.console_app.arn}:*"]
  }
}

resource "aws_iam_role_policy" "console_app" {
  name   = "groundguard-console-app"
  role   = aws_iam_role.console_app.id
  policy = data.aws_iam_policy_document.console_app.json
}

resource "aws_lambda_function" "console_app" {
  function_name    = "groundguard-console-app"
  role             = aws_iam_role.console_app.arn
  handler          = "handler.handler"
  runtime          = "nodejs22.x"
  timeout          = 15
  memory_size      = 1024
  filename         = data.archive_file.console_app.output_path
  source_code_hash = data.archive_file.console_app.output_base64sha256

  environment {
    variables = {
      USERS_TABLE    = aws_dynamodb_table.console_users.name
      SESSIONS_TABLE = aws_dynamodb_table.console_sessions.name
    }
  }

  depends_on = [aws_cloudwatch_log_group.console_app]
}

resource "aws_lambda_function_url" "console_app" {
  function_name      = aws_lambda_function.console_app.function_name
  authorization_type = "NONE"
}

resource "aws_lambda_permission" "console_app_url" {
  statement_id           = "AllowPublicFunctionUrl"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.console_app.function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "console_app_invoke" {
  statement_id             = "AllowPublicInvokeViaUrl"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.console_app.function_name
  principal                = "*"
  invoked_via_function_url = true
}

output "console_url" {
  value = aws_lambda_function_url.console_app.function_url
}
