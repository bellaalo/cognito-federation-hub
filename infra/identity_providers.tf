# Attribute-mapping keys are user pool attributes. Values are IdP claim names.
# Cognito ignores a mapped claim that is absent and not required. It flattens
# multi-value attributes into one bracketed, comma-delimited, URL-encoded string.

resource "aws_cognito_identity_provider" "okta" {
  count = var.enable_okta ? 1 : 0

  user_pool_id  = aws_cognito_user_pool.main.id
  provider_name = var.okta_provider_name
  provider_type = "OIDC"

  provider_details = {
    client_id                 = var.okta_client_id
    client_secret             = var.okta_client_secret
    attributes_request_method = "GET"
    authorize_scopes          = var.okta_authorize_scopes
    oidc_issuer               = var.okta_issuer_url
  }

  attribute_mapping = var.okta_attribute_mapping
  idp_identifiers   = [var.okta_idp_identifier]

  lifecycle {
    precondition {
      condition = (
        var.okta_client_id != "" &&
        var.okta_client_secret != "" &&
        startswith(var.okta_issuer_url, "https://") &&
        !endswith(var.okta_issuer_url, "/") &&
        !strcontains(var.okta_issuer_url, "/.well-known/")
      )
      error_message = "enable_okta requires okta_client_id, okta_client_secret, and an https issuer URL with no trailing slash and no /.well-known/ path."
    }

    # Cognito fills these in from the issuer's discovery document.
    ignore_changes = [
      provider_details["attributes_url"],
      provider_details["attributes_url_add_attributes"],
      provider_details["authorize_url"],
      provider_details["jwks_uri"],
      provider_details["token_url"],
    ]
  }
}

resource "aws_cognito_identity_provider" "entra" {
  count = var.enable_entra ? 1 : 0

  user_pool_id  = aws_cognito_user_pool.main.id
  provider_name = var.entra_provider_name
  provider_type = "SAML"

  provider_details = {
    MetadataURL = var.entra_metadata_url
    IDPInit     = var.entra_idp_initiated_sign_in ? "true" : "false"
    IDPSignout  = var.entra_sso_sign_out ? "true" : "false"
  }

  attribute_mapping = var.entra_attribute_mapping
  idp_identifiers   = [var.entra_idp_identifier]

  lifecycle {
    precondition {
      condition     = startswith(var.entra_metadata_url, "https://")
      error_message = "enable_entra requires an https entra_metadata_url."
    }

    # Cognito adds these from the metadata document after create.
    ignore_changes = [
      provider_details["ActiveEncryptionCertificate"],
      provider_details["SLORedirectBindingURI"],
      provider_details["SSORedirectBindingURI"],
    ]
  }
}

resource "aws_cognito_identity_provider" "google" {
  count = var.enable_google ? 1 : 0

  user_pool_id  = aws_cognito_user_pool.main.id
  provider_name = "Google"
  provider_type = "Google"

  provider_details = {
    client_id        = var.google_client_id
    client_secret    = var.google_client_secret
    authorize_scopes = "openid email profile"
  }

  attribute_mapping = var.google_attribute_mapping

  lifecycle {
    precondition {
      condition     = var.google_client_id != "" && var.google_client_secret != ""
      error_message = "enable_google requires google_client_id and google_client_secret."
    }

    ignore_changes = [
      provider_details["attributes_url"],
      provider_details["attributes_url_add_attributes"],
      provider_details["authorize_url"],
      provider_details["oidc_issuer"],
      provider_details["token_url"],
    ]
  }
}
