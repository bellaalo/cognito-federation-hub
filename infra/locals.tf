locals {
  linkable_providers = join(",", compact([
    var.enable_okta ? var.okta_provider_name : "",
    var.enable_entra ? var.entra_provider_name : "",
    var.enable_google ? "Google" : "",
  ]))

  email_trusted_providers = join(",", compact([
    var.enable_entra && var.entra_trust_email_claim ? var.entra_provider_name : "",
  ]))

  idp_identifiers = join(",", compact([
    var.enable_okta ? var.okta_idp_identifier : "",
    var.enable_entra ? var.entra_idp_identifier : "",
  ]))

  identity_providers = var.enable_google ? "Google" : ""

  supported_identity_providers = concat(
    ["COGNITO"],
    aws_cognito_identity_provider.okta[*].provider_name,
    aws_cognito_identity_provider.entra[*].provider_name,
    aws_cognito_identity_provider.google[*].provider_name,
  )

  # Prefix domains use this hostname. JWT issuer and JWKS do not: those use
  # https://cognito-idp.<region>.amazonaws.com/<user-pool-id>.
  domain_hostname = "${aws_cognito_user_pool_domain.main.domain}.auth.${data.aws_region.current.region}.amazoncognito.com"
}
