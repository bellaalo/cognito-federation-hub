# Configure Okta

Okta is an OIDC identity provider in front of the user pool. Cognito, not the sample app, is the OIDC client. The sample app only redirects to Cognito. The hub design is in [architecture.md](architecture.md). Deploy steps are in the [README](../README.md).

Use the Terraform outputs after apply:

* Redirect URI: `oidc_redirect_url`, which is `https://<prefix>.auth.<region>.amazoncognito.com/oauth2/idpresponse`
* Issuer you will give Cognito: the Okta authorization server issuer, with no `/.well-known/openid-configuration` suffix and no trailing slash

Menu names in the Okta Admin Console move. The settings below are the ones Cognito requires even if the labels differ.

## 1. Create the OIDC application

1. In the Okta Admin Console, open **Applications** > **Applications** > **Create App Integration**.
2. Choose **OIDC - OpenID Connect** and **Web Application**. Cognito exchanges the code with a client secret, so this app is a confidential web client.
3. Set **Sign-in redirect URIs** to the `oidc_redirect_url` output exactly. Scheme, host, and path all matter. The path is `/oauth2/idpresponse`.
4. Leave **Sign-out redirect URIs** empty, or point them at your own application. Cognito’s `/logout` endpoint does not sign the user out of Okta. Do not put the Cognito ACS or `/oauth2/idpresponse` URL in the sign-out field.
5. Do not require PKCE on this Okta app. PKCE in this repository is between the sample app and Cognito. Cognito’s call to Okta is a confidential-client code exchange.
6. Assign the people who should be allowed to sign in. If the app requires assignment, unassigned users cannot authenticate.
7. Copy the client id and client secret.

## 2. Choose the issuer

Use a custom authorization server so you can add a groups claim.

* Default authorization server: `https://<your-okta-domain>/oauth2/default`
* An org authorization server (`https://<your-okta-domain>`) is a valid OIDC issuer, but it is a poor place for a custom groups claim

Confirm discovery in a browser:

`https://<issuer>/.well-known/openid-configuration`

Pass the issuer, not that discovery URL, as `okta_issuer_url`.

## 3. Add a groups claim

Cognito reads the ID token and the `userInfo` response, and it prefers the ID token when both contain a mapped claim. Put `groups` in the ID token.

1. Open **Security** > **API** > **Authorization Servers**.
2. Open the server whose issuer you configured (usually `default`).
3. Open **Claims** > **Add Claim**.
4. Name the claim `groups`. The default Terraform mapping writes that claim to `custom:idp_groups`. If you change the claim name, change `okta_attribute_mapping` to match.
5. Include it in the **ID Token**, always, or whenever the `profile` scope is requested. This module requests `openid email profile` from Okta.
6. Value type **Groups**, filter **Matches regex**, value `.*`. Narrow the regex if the organization should not release every group.
7. Save the claim.

Cognito flattens a multi-value attribute into one bracketed, comma-delimited, URL-encoded string. The pre token function parses that form. Group names still have to be on `idp_group_allowlist` (default `admins`, `engineers`, `readers`) before they are copied into `cognito:groups`.

## 4. Give the values to Terraform

```bash
export TF_VAR_enable_okta=true
export TF_VAR_okta_issuer_url='https://your-org.okta.com/oauth2/default'
export TF_VAR_okta_client_id='...'
export TF_VAR_okta_client_secret='...'
```

Do not commit the secret. It will be stored in Terraform state because Cognito’s identity-provider API stores it. Use an encrypted remote backend for any real account.

Apply from `infra/`. The provider is created only when `enable_okta` is true. Its `idp_identifiers` value defaults to `okta`, which is what the sample sends as `idp_identifier`.

## 5. What Cognito maps

| User pool attribute | Okta claim |
| --- | --- |
| `email` | `email` |
| `email_verified` | `email_verified` |
| `given_name` | `given_name` |
| `family_name` | `family_name` |
| `custom:idp_groups` | `groups` |

`email` is required on the pool. Okta must release it, which is why the `email` scope is requested. The pre sign-up function links an Okta user to a native user only when the mapped `email_verified` value is the string `true`. Okta sets that claim for addresses it has verified. If the claim is missing or false, this module does not link the identity. With `deny_unverified_email` left at its default `false`, Cognito still creates a separate federated profile.

Cognito builds the federated username from the OIDC `sub`, prefixed with the provider name (`Okta_<sub>`). That prefix is why the provider name has no underscore.

## 6. Sign-in check

1. Create a confirmed native user whose `email` matches the Okta user’s email and whose `email_verified` attribute is `true`. Commands are in the [README](../README.md).
2. Start the sample app and choose **Continue with okta**.
3. The browser should leave Cognito for Okta without stopping on the managed login chooser, then return to `http://localhost:3000/callback`.
4. The page shows one `sub`. A linked user keeps the native user’s `sub`. The ID token `identities` claim lists Okta.

If Okta shows a redirect error, the redirect URI does not match `oidc_redirect_url`. If Cognito returns `attributes required: [email]`, the `email` scope or the email mapping is missing.
