# The functions use boto3 from the Python 3.12 Lambda runtime, so the archive
# is the source file only. The archive provider builds the zip during plan
# and apply.

data "archive_file" "pre_sign_up" {
  type        = "zip"
  source_file = "${path.module}/../lambdas/pre_sign_up/pre_sign_up.py"
  output_path = "${path.module}/.build/pre_sign_up.zip"
}

data "archive_file" "pre_token" {
  type        = "zip"
  source_file = "${path.module}/../lambdas/pre_token_generation/pre_token_generation.py"
  output_path = "${path.module}/.build/pre_token.zip"
}

resource "aws_iam_role" "pre_sign_up" {
  name = "${var.name_prefix}-pre-sign-up"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role" "pre_token" {
  name = "${var.name_prefix}-pre-token"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_cloudwatch_log_group" "pre_sign_up" {
  name              = "/aws/lambda/${var.name_prefix}-pre-sign-up"
  retention_in_days = var.log_retention_days
}

resource "aws_cloudwatch_log_group" "pre_token" {
  name              = "/aws/lambda/${var.name_prefix}-pre-token"
  retention_in_days = var.log_retention_days
}

resource "aws_iam_role_policy" "pre_sign_up" {
  name = "${var.name_prefix}-pre-sign-up"
  role = aws_iam_role.pre_sign_up.id

  # userpool/* avoids a cycle: the pool's lambda_config references this
  # function, so the function's role cannot also reference the pool ARN.
  # The resource policy below still limits which pool may invoke it.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "LinkFederatedIdentities"
        Effect = "Allow"
        Action = [
          "cognito-idp:AdminLinkProviderForUser",
          "cognito-idp:ListUsers",
        ]
        Resource = "arn:${data.aws_partition.current.partition}:cognito-idp:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:userpool/*"
      },
      {
        Sid    = "WriteOwnLogStream"
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents",
        ]
        Resource = "${aws_cloudwatch_log_group.pre_sign_up.arn}:*"
      },
    ]
  })
}

resource "aws_iam_role_policy" "pre_token" {
  name = "${var.name_prefix}-pre-token"
  role = aws_iam_role.pre_token.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "WriteOwnLogStream"
      Effect = "Allow"
      Action = [
        "logs:CreateLogStream",
        "logs:PutLogEvents",
      ]
      Resource = "${aws_cloudwatch_log_group.pre_token.arn}:*"
    }]
  })
}

resource "aws_lambda_function" "pre_sign_up" {
  function_name    = "${var.name_prefix}-pre-sign-up"
  role             = aws_iam_role.pre_sign_up.arn
  runtime          = "python3.12"
  handler          = "pre_sign_up.handler"
  filename         = data.archive_file.pre_sign_up.output_path
  source_code_hash = data.archive_file.pre_sign_up.output_base64sha256
  architectures    = ["x86_64"]
  timeout          = 10
  memory_size      = 128

  environment {
    variables = {
      LINKABLE_PROVIDERS      = local.linkable_providers
      EMAIL_TRUSTED_PROVIDERS = local.email_trusted_providers
      DENY_UNVERIFIED_EMAIL   = var.deny_unverified_email ? "true" : "false"
    }
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.pre_sign_up.name
  }

  depends_on = [aws_iam_role_policy.pre_sign_up]
}

resource "aws_lambda_function" "pre_token" {
  function_name    = "${var.name_prefix}-pre-token"
  role             = aws_iam_role.pre_token.arn
  runtime          = "python3.12"
  handler          = "pre_token_generation.handler"
  filename         = data.archive_file.pre_token.output_path
  source_code_hash = data.archive_file.pre_token.output_base64sha256
  architectures    = ["x86_64"]
  timeout          = 5
  memory_size      = 128

  environment {
    variables = {
      GROUP_ROLE_MAP       = jsonencode(var.group_role_map)
      IDP_GROUP_ALLOWLIST  = join(",", var.idp_group_allowlist)
      IDP_GROUPS_ATTRIBUTE = "custom:idp_groups"
    }
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.pre_token.name
  }

  depends_on = [aws_iam_role_policy.pre_token]
}

resource "aws_lambda_permission" "pre_sign_up" {
  statement_id  = "AllowCognitoPreSignUp"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.pre_sign_up.function_name
  principal     = "cognito-idp.amazonaws.com"
  source_arn    = aws_cognito_user_pool.main.arn
}

resource "aws_lambda_permission" "pre_token" {
  statement_id  = "AllowCognitoPreToken"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.pre_token.function_name
  principal     = "cognito-idp.amazonaws.com"
  source_arn    = aws_cognito_user_pool.main.arn
}
