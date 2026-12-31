resource "aws_dynamodb_table" "console_users" {
  name           = "groundguard-console-users"
  billing_mode   = "PROVISIONED"
  read_capacity  = 1
  write_capacity = 1
  hash_key       = "username"

  attribute {
    name = "username"
    type = "S"
  }
}

resource "aws_dynamodb_table" "console_sessions" {
  name           = "groundguard-console-sessions"
  billing_mode   = "PROVISIONED"
  read_capacity  = 2
  write_capacity = 2
  hash_key       = "sid_hash"

  attribute {
    name = "sid_hash"
    type = "S"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }
}

data "aws_iam_policy_document" "console_auth" {
  statement {
    actions   = ["dynamodb:GetItem", "dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.console_users.arn]
  }

  statement {
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem"]
    resources = [aws_dynamodb_table.console_sessions.arn]
  }
}

resource "aws_iam_role_policy" "console_auth" {
  name   = "groundguard-console-auth"
  role   = aws_iam_role.console_app.id
  policy = data.aws_iam_policy_document.console_auth.json
}
