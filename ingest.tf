locals {
  ingest_nodes = ["SAT-01", "SAT-02"]
  key_prefix   = "/groundguard/node-keys/"
}

resource "aws_dynamodb_table" "ingest_seq" {
  name         = "groundguard-ingest-seq"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "node_id"

  attribute {
    name = "node_id"
    type = "S"
  }
}

resource "aws_cloudwatch_log_group" "ingest" {
  name              = "/aws/lambda/groundguard-ingest"
  retention_in_days = 14
}

data "archive_file" "ingest" {
  type        = "zip"
  source_dir  = "${path.module}/ingest"
  output_path = "${path.module}/.build/ingest.zip"
  excludes    = ["test_verifier.py", "__pycache__"]
}

resource "aws_iam_role" "ingest" {
  name = "groundguard-ingest"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "ingest" {
  name = "ingest-least-privilege"
  role = aws_iam_role.ingest.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.ingest.arn}:*"
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:UpdateItem"]
        Resource = aws_dynamodb_table.ingest_seq.arn
      },
      {
        Effect   = "Allow"
        Action   = ["ssm:GetParameter"]
        Resource = "arn:aws:ssm:eu-west-2:*:parameter/groundguard/node-keys/*"
      },
      {
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = aws_sns_topic.alerts.arn
      },
    ]
  })
}

resource "aws_lambda_function" "ingest" {
  function_name    = "groundguard-ingest"
  role             = aws_iam_role.ingest.arn
  runtime          = "python3.12"
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.ingest.output_path
  source_code_hash = data.archive_file.ingest.output_base64sha256
  timeout          = 10
  memory_size      = 128

  environment {
    variables = {
      TABLE      = aws_dynamodb_table.ingest_seq.name
      TOPIC_ARN  = aws_sns_topic.alerts.arn
      KEY_PREFIX = local.key_prefix
      NODES      = join(",", local.ingest_nodes)
    }
  }

  depends_on = [aws_cloudwatch_log_group.ingest, aws_iam_role_policy.ingest]
}

resource "aws_lambda_function_url" "ingest" {
  function_name      = aws_lambda_function.ingest.function_name
  authorization_type = "NONE"
}

resource "aws_lambda_permission" "ingest_url" {
  statement_id           = "AllowPublicFunctionUrl"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.ingest.function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "ingest_invoke" {
  statement_id             = "AllowPublicInvokeViaUrl"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.ingest.function_name
  principal                = "*"
  invoked_via_function_url = true
}

output "ingest_url" {
  value = aws_lambda_function_url.ingest.function_url
}
