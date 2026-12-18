output "user_pool_id" {
  description = "User pool id. Also the suffix of the SAML SP entity ID."
  value       = aws_cognito_user_pool.main.id
}

output "user_pool_arn" {
  description = "User pool ARN."
  value       = aws_cognito_user_pool.main.arn
}

output "user_pool_domain" {
  description = "Prefix-domain hostname, without a scheme. The sample app's COGNITO_DOMAIN."
  value       = local.domain_hostname
}

output "app_client_id" {
  description = "Public app client id."
  value       = aws_cognito_user_pool_client.web.id
}

output "sp_entity_id" {
  description = "SAML audience / entity ID to register in Entra."
  value       = "urn:amazon:cognito:sp:${aws_cognito_user_pool.main.id}"
}

output "saml_acs_url" {
  description = "Assertion consumer service URL. Entra's reply URL."
  value       = "https://${local.domain_hostname}/saml2/idpresponse"
}

output "saml_slo_url" {
  description = "SAML single logout URL Cognito publishes for this domain."
  value       = "https://${local.domain_hostname}/saml2/logout"
}

output "oidc_redirect_url" {
  description = "Redirect URI to register on Okta and Google. Cognito collects the IdP authorization code here."
  value       = "https://${local.domain_hostname}/oauth2/idpresponse"
}

output "issuer" {
  description = "JWT issuer and the host of the pool JWKS. This is not the prefix domain."
  value       = "https://cognito-idp.${data.aws_region.current.region}.amazonaws.com/${aws_cognito_user_pool.main.id}"
}

output "sample_app_env" {
  description = "Environment for sample-app/.env. Contains no IdP client secrets."
  value       = <<-EOT
    COGNITO_DOMAIN=${local.domain_hostname}
    AWS_REGION=${data.aws_region.current.region}
    USER_POOL_ID=${aws_cognito_user_pool.main.id}
    CLIENT_ID=${aws_cognito_user_pool_client.web.id}
    REDIRECT_URI=${var.callback_urls[0]}
    LOGOUT_URI=${var.logout_urls[0]}
    IDP_IDENTIFIERS=${local.idp_identifiers}
    IDENTITY_PROVIDERS=${local.identity_providers}
    SCOPES=${join(" ", var.oauth_scopes)}
  EOT
}
