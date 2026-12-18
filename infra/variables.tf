variable "aws_region" {
  type        = string
  description = "Region for the user pool, Lambdas, and the prefix-domain hostname."
  default     = "us-east-1"
}

variable "name_prefix" {
  type        = string
  description = "Prefix for the user pool, app client, groups, and Lambda function names."
  default     = "federation-hub"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,38}[a-z0-9]$", var.name_prefix))
    error_message = "name_prefix must be 2-40 characters, start with a letter, and contain only lowercase letters, digits, and hyphens."
  }
}

variable "domain_prefix" {
  type        = string
  description = "Globally unique Cognito prefix domain. The hostname is <prefix>.auth.<region>.amazoncognito.com."

  validation {
    condition     = can(regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", var.domain_prefix))
    error_message = "domain_prefix must match the Cognito prefix pattern: lowercase letters, digits, and hyphens, and it cannot start or end with a hyphen."
  }
}

variable "user_pool_tier" {
  type        = string
  description = "Feature plan. V2_0 and V3_0 pre token generation require ESSENTIALS or PLUS."
  default     = "ESSENTIALS"

  validation {
    condition     = contains(["ESSENTIALS", "PLUS"], var.user_pool_tier)
    error_message = "user_pool_tier must be ESSENTIALS or PLUS. LITE cannot host the access-token customization trigger this module configures."
  }
}

variable "pre_token_lambda_version" {
  type        = string
  description = "Pre token generation event version. V2_0 customizes user tokens. V3_0 also customizes machine-to-machine access tokens."
  default     = "V2_0"

  validation {
    condition     = contains(["V2_0", "V3_0"], var.pre_token_lambda_version)
    error_message = "pre_token_lambda_version must be V2_0 or V3_0."
  }
}

variable "mfa_configuration" {
  type        = string
  description = "OFF, OPTIONAL, or ON. OPTIONAL and ON enable TOTP software-token MFA. SMS MFA is not configured."
  default     = "OFF"

  validation {
    condition     = contains(["OFF", "OPTIONAL", "ON"], var.mfa_configuration)
    error_message = "mfa_configuration must be OFF, OPTIONAL, or ON."
  }
}

variable "allow_admin_create_user_only" {
  type        = bool
  description = "When true, the SignUp API is closed. Federated first sign-in can still create a profile. Workforce pools usually keep this true."
  default     = true
}

variable "deletion_protection" {
  type        = string
  description = "ACTIVE prevents DeleteUserPool until the flag is turned off. The demo default is INACTIVE so destroy works."
  default     = "INACTIVE"

  validation {
    condition     = contains(["ACTIVE", "INACTIVE"], var.deletion_protection)
    error_message = "deletion_protection must be ACTIVE or INACTIVE."
  }
}

variable "callback_urls" {
  type        = list(string)
  description = "Allowed OAuth callback URLs for the authorization code flow. The sample app uses the first value."
  default     = ["http://localhost:3000/callback"]

  validation {
    condition = length(var.callback_urls) > 0 && alltrue([
      for url in var.callback_urls :
      can(regex("^https://", url)) || can(regex("^http://(localhost|127\\.0\\.0\\.1)(:[0-9]+)?(/|$)", url))
    ])
    error_message = "Provide at least one callback URL that is https, or http on localhost or 127.0.0.1."
  }
}

variable "logout_urls" {
  type        = list(string)
  description = "Allowed sign-out URLs. Cognito will only redirect logout_uri to one of these."
  default     = ["http://localhost:3000/"]

  validation {
    condition = length(var.logout_urls) > 0 && alltrue([
      for url in var.logout_urls :
      can(regex("^https://", url)) || can(regex("^http://(localhost|127\\.0\\.0\\.1)(:[0-9]+)?(/|$)", url))
    ])
    error_message = "Provide at least one logout URL that is https, or http on localhost or 127.0.0.1."
  }
}

variable "oauth_scopes" {
  type        = list(string)
  description = "OAuth scopes the app client may issue. openid, email, and profile do not need a resource server."
  default     = ["openid", "email", "profile"]

  validation {
    condition     = length(var.oauth_scopes) > 0 && alltrue([for scope in var.oauth_scopes : !strcontains(scope, " ")])
    error_message = "oauth_scopes must contain at least one scope, and a scope cannot contain a space."
  }
}

variable "log_retention_days" {
  type        = number
  description = "CloudWatch retention for the trigger functions."
  default     = 14

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365], var.log_retention_days)
    error_message = "log_retention_days must be a CloudWatch retention value."
  }
}

variable "deny_unverified_email" {
  type        = bool
  description = "When true, the pre sign-up function fails federated sign-in if the email assertion is not trusted. When false, that sign-in continues as a separate federated profile and is not linked."
  default     = false
}

variable "group_role_map" {
  type        = map(string)
  description = "Maps a Cognito or IdP group name to an application role placed in the roles claim. This is not an IAM role ARN."
  default = {
    admins    = "admin"
    engineers = "engineer"
    readers   = "reader"
  }
}

variable "idp_group_allowlist" {
  type        = list(string)
  description = "IdP group names that may be copied into cognito:groups. Pool groups already on the user are kept either way. An empty list turns the filter off."
  default     = ["admins", "engineers", "readers"]

  validation {
    condition     = alltrue([for group in var.idp_group_allowlist : !strcontains(group, ",")])
    error_message = "idp_group_allowlist entries cannot contain commas."
  }
}

variable "demo_groups" {
  description = "Example user-pool groups. Membership is assigned by an operator. The IdP does not write these memberships."
  type = list(object({
    name        = string
    description = string
    precedence  = number
  }))
  default = [
    {
      name        = "admins"
      description = "Example administrators group for the reference demo."
      precedence  = 10
    },
    {
      name        = "engineers"
      description = "Example engineers group for the reference demo."
      precedence  = 20
    },
    {
      name        = "readers"
      description = "Example read-only group for the reference demo."
      precedence  = 30
    },
  ]
}

variable "enable_okta" {
  type        = bool
  description = "Create an OIDC identity provider for Okta."
  default     = false
}

variable "okta_provider_name" {
  type        = string
  description = "Cognito provider name for Okta. Passed as identity_provider, and used as the federated username prefix. No underscores."
  default     = "Okta"

  validation {
    condition     = can(regex("^[A-Za-z][A-Za-z0-9]{2,31}$", var.okta_provider_name))
    error_message = "okta_provider_name must be 3-32 letters and digits and must not contain an underscore."
  }
}

variable "okta_idp_identifier" {
  type        = string
  description = "Value the sample app sends as idp_identifier to skip the managed login chooser."
  default     = "okta"

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9.@-]{0,127}$", var.okta_idp_identifier))
    error_message = "okta_idp_identifier contains unsupported characters."
  }
}

variable "okta_issuer_url" {
  type        = string
  description = "Okta issuer URL without a trailing slash or /.well-known/openid-configuration. Example: https://your-org.okta.com/oauth2/default."
  default     = ""
}

variable "okta_client_id" {
  type        = string
  description = "Client id of the Okta app that trusts Cognito's /oauth2/idpresponse redirect."
  default     = ""
}

variable "okta_client_secret" {
  type        = string
  description = "Okta client secret. Sensitive. It is written to Terraform state. Prefer TF_VAR_okta_client_secret over a committed file."
  default     = ""
  sensitive   = true
}

variable "okta_authorize_scopes" {
  type        = string
  description = "Space-delimited scopes Cognito requests from Okta. openid is required. email is required for the email and email_verified claims."
  default     = "openid email profile"
}

variable "okta_attribute_mapping" {
  type        = map(string)
  description = "Map of user pool attribute to Okta claim. Keys are Cognito attributes. custom:idp_groups must already exist on the pool, which this module creates."
  default = {
    email               = "email"
    email_verified      = "email_verified"
    given_name          = "given_name"
    family_name         = "family_name"
    "custom:idp_groups" = "groups"
  }
}

variable "enable_entra" {
  type        = bool
  description = "Create a SAML 2.0 identity provider for Microsoft Entra ID."
  default     = false
}

variable "entra_provider_name" {
  type        = string
  description = "Cognito provider name for Entra ID. No underscores."
  default     = "EntraID"

  validation {
    condition     = can(regex("^[A-Za-z][A-Za-z0-9]{2,31}$", var.entra_provider_name))
    error_message = "entra_provider_name must be 3-32 letters and digits and must not contain an underscore."
  }
}

variable "entra_idp_identifier" {
  type        = string
  description = "Value the sample app sends as idp_identifier for the Entra SAML provider."
  default     = "entra"

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9.@-]{0,127}$", var.entra_idp_identifier))
    error_message = "entra_idp_identifier contains unsupported characters."
  }
}

variable "entra_metadata_url" {
  type        = string
  description = "Entra federation metadata URL. Do not commit the downloaded XML; Cognito reads this URL."
  default     = ""
}

variable "entra_idp_initiated_sign_in" {
  type        = bool
  description = "Sets SAML IDPInit. Leave false so only SP-initiated sign-in, started at Cognito's authorize endpoint, is accepted."
  default     = false
}

variable "entra_sso_sign_out" {
  type        = bool
  description = "Sets SAML IDPSignout. When true and the metadata publishes a logout endpoint, Cognito runs SAML single logout."
  default     = true
}

variable "entra_trust_email_claim" {
  type        = bool
  description = "When true, the pre sign-up function may link this SAML provider on email even if the assertion has no email_verified claim. An explicit false claim is still rejected."
  default     = true
}

variable "entra_attribute_mapping" {
  type        = map(string)
  description = "Map of user pool attribute to SAML attribute name. Values are the claim names Entra puts in the assertion."
  default = {
    email               = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"
    given_name          = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname"
    family_name         = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname"
    "custom:idp_groups" = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"
  }
}

variable "enable_google" {
  type        = bool
  description = "Create the built-in Google social provider. Google is selected with identity_provider=Google. Social providers do not use idp_identifier."
  default     = false
}

variable "google_client_id" {
  type        = string
  description = "Google OAuth web client id."
  default     = ""
}

variable "google_client_secret" {
  type        = string
  description = "Google OAuth client secret. Sensitive. It is written to Terraform state."
  default     = ""
  sensitive   = true
}

variable "google_attribute_mapping" {
  type        = map(string)
  description = "Map of user pool attribute to Google claim. Google's basic profile does not include Workspace groups."
  default = {
    email          = "email"
    email_verified = "email_verified"
    given_name     = "given_name"
    family_name    = "family_name"
  }
}
