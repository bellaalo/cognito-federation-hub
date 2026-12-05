resource "aws_cognito_user_pool" "main" {
  name           = var.name_prefix
  user_pool_tier = var.user_pool_tier

  # Case sensitivity cannot be changed later. Federated usernames are
  # <ProviderName>_<subject>. A case-insensitive pool lowercases that whole
  # value, including the subject the pre sign-up function must pass to
  # AdminLinkProviderForUser. Keep the pool case sensitive so the subject
  # survives. See the attribute-mapping guide.
  username_configuration {
    case_sensitive = true
  }

  # Email is required so an IdP that omits it fails federation. It is not an
  # alias and not a username attribute. Cognito can store the same email on
  # more than one user in that configuration, so the pre sign-up function
  # refuses to link when more than one confirmed user has that verified email.
  auto_verified_attributes = ["email"]

  admin_create_user_config {
    allow_admin_create_user_only = var.allow_admin_create_user_only
  }

  account_recovery_setting {
    recovery_mechanism {
      name     = "verified_email"
      priority = 1
    }
  }

  user_attribute_update_settings {
    attributes_require_verification_before_update = ["email"]
  }

  mfa_configuration = var.mfa_configuration

  dynamic "software_token_mfa_configuration" {
    for_each = var.mfa_configuration == "OFF" ? [] : [1]
    content {
      enabled = true
    }
  }

  password_policy {
    minimum_length                   = 12
    require_lowercase                = true
    require_uppercase                = true
    require_numbers                  = true
    require_symbols                  = true
    temporary_password_validity_days = 7
  }

  deletion_protection = var.deletion_protection

  schema {
    attribute_data_type      = "String"
    developer_only_attribute = false
    mutable                  = true
    name                     = "email"
    required                 = true

    string_attribute_constraints {
      min_length = 0
      max_length = 2048
    }
  }

  # IdP group assertions are stored here, then read by the pre token trigger.
  # Custom attributes mapped from an IdP must be mutable. The token claim is
  # custom:idp_groups; the schema name omits the custom: prefix.
  schema {
    attribute_data_type      = "String"
    developer_only_attribute = false
    mutable                  = true
    name                     = "idp_groups"
    required                 = false

    string_attribute_constraints {
      min_length = 0
      max_length = 2048
    }
  }

  lambda_config {
    pre_sign_up = aws_lambda_function.pre_sign_up.arn

    pre_token_generation_config {
      lambda_arn     = aws_lambda_function.pre_token.arn
      lambda_version = var.pre_token_lambda_version
    }
  }
}

resource "aws_cognito_user_pool_domain" "main" {
  domain                = var.domain_prefix
  user_pool_id          = aws_cognito_user_pool.main.id
  managed_login_version = 2
}

resource "aws_cognito_user_group" "demo" {
  for_each = { for group in var.demo_groups : group.name => group }

  user_pool_id = aws_cognito_user_pool.main.id
  name         = each.value.name
  description  = each.value.description
  precedence   = each.value.precedence
}
