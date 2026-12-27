# Configure Google

Google is optional. The module uses Cognito’s built-in Google provider, whose provider name is `Google`. That name is not an `idp_identifier`. The authorize endpoint selects it with `identity_provider=Google`. AWS documents `idp_identifier` for SAML and OIDC providers. The hub design is in [architecture.md](architecture.md). Deploy steps are in the [README](../README.md).

Google’s OpenID profile does not include Workspace group membership. Users who sign in with Google get application groups only from Cognito group membership, not from a Google groups claim. This module does not map a groups claim for Google.

## 1. Create an OAuth web client

1. In Google Cloud, configure the OAuth consent screen for the project. While the app is in testing, add the Google accounts that should be able to sign in as test users.
2. Open **APIs & Services** > **Credentials** > **Create credentials** > **OAuth client ID**.
3. Choose **Web application**.
4. Add an authorized redirect URI set to the Terraform output `oidc_redirect_url`: `https://<prefix>.auth.<region>.amazoncognito.com/oauth2/idpresponse`.
5. Copy the client id and client secret.

## 2. Give the values to Terraform

```bash
export TF_VAR_enable_google=true
export TF_VAR_google_client_id='...'
export TF_VAR_google_client_secret='...'
```

Do not commit the secret. Cognito stores it, so it will be in Terraform state.

The provider requests `openid email profile` and maps `email`, `email_verified`, `given_name`, and `family_name`. Linking requires `email_verified=true`, which Google sends for verified Gmail addresses. The pre sign-up function still requires the native user’s email to be verified and the match to be unique.

## 3. Sign-in check

Set `IDENTITY_PROVIDERS=Google` in the sample app environment (the `sample_app_env` output does this when Google is enabled). Choose **Continue with Google**. The authorize URL contains `identity_provider=Google` and does not contain `idp_identifier`.
