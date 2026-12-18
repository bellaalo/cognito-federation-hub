# Cognito federation hub

**This is a reference demo, not a production identity service.** It shows one way to put an Amazon Cognito user pool in front of Okta (OIDC), Microsoft Entra ID (SAML 2.0), and optional Google, then issue the application a single pair of tokens. Nothing here is deployed for you. Continuous integration runs unit tests and `terraform validate`. It does not apply the stack and it does not publish performance numbers.

The pool is the application’s OIDC provider. The workforce IdPs stay upstream. The sample app never holds an Okta, Entra, or Google client secret.

## Sign-in flow

`idp_identifier` on the authorize endpoint skips the managed login chooser and sends the browser to that SAML or OIDC provider. With no identifier and no `identity_provider`, the same endpoint shows managed login. Google is selected with `identity_provider=Google` because `idp_identifier` is for SAML and OIDC providers.

```mermaid
sequenceDiagram
    actor User
    participant App as Sample app
    participant Cognito as Amazon Cognito
    participant IdP as Okta or Entra ID
    participant Pre as Pre sign-up Lambda
    participant Token as Pre token Lambda

    User->>App: Open a sign-in link
    App->>User: Redirect to /oauth2/authorize with PKCE, state, nonce, and idp_identifier
    User->>Cognito: GET /oauth2/authorize
    Cognito->>IdP: Redirect to the IdP
    IdP->>User: Authenticate
    alt Okta OIDC
        IdP->>Cognito: Authorization code at /oauth2/idpresponse
    else Entra SAML
        IdP->>Cognito: SAML response at /saml2/idpresponse
    end
    opt First sign-in for this federated identity
        Cognito->>Pre: PreSignUp_ExternalProvider
        Pre->>Cognito: AdminLinkProviderForUser when one verified native user matches
    end
    Cognito->>Token: TokenGeneration_HostedAuth
    Token->>Cognito: Add the roles claim and replace cognito:groups
    Cognito->>App: Redirect to the app callback with an authorization code
    App->>Cognito: POST /oauth2/token with code_verifier
    Cognito->>App: ID token, access token, and refresh token
    App->>App: Verify signature, issuer, token use, client, expiry, and nonce
    App->>User: Show verified claims
```

More detail, including the link decision and the claim names, is in [docs/architecture.md](docs/architecture.md).

## Design decisions

**User pool, not identity pool.** An identity pool vends temporary AWS credentials. This demo brokers application sign-in and tokens. It does not create an identity pool or IAM roles for groups.

**Terraform, with providers behind flags.** `enable_okta`, `enable_entra`, and `enable_google` default to false, so a plan with no IdP secrets still creates the pool, the prefix domain, the public app client, the example groups, and both triggers. Secrets are variables. The example tfvars file does not contain any.

**Essentials tier and pre token generation V2_0.** Access-token customization uses trigger event version `V2_0` or `V3_0`, which AWS limits to the Essentials and Plus feature plans. The default is Essentials and `V2_0`. `V3_0` also covers machine-to-machine access tokens; this app client does not enable the client-credentials grant. Lite is rejected by variable validation because it cannot host this trigger configuration. Feature plans are described in [Amazon Cognito feature plans](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-sign-in-feature-plans.html). This README does not restate prices.

**Public app client, authorization code, PKCE.** The sample is a browser app with a small backend. It has no client secret. Implicit grant is not enabled. The app client allows the `openid`, `email`, and `profile` scopes.

**Managed login on a prefix domain.** The domain resource sets managed login branding version 2. The hostname is `<prefix>.auth.<region>.amazoncognito.com`. A custom domain is a better fit when people see the sign-in host; AWS documents that choice in [Using the Amazon Cognito prefix domain](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-assign-domain-prefix.html). This module does not create one, because that also requires an ACM certificate in `us-east-1` and DNS.

**Case-sensitive usernames.** Cognito’s federated username is `<ProviderName>_<subject>`. In a case-insensitive pool the whole value is lowercased, including the subject. `AdminLinkProviderForUser` with `Cognito_Subject` needs that subject. Case sensitivity cannot be changed after the pool is created, so the module sets it at create time. Provider names are restricted to letters and digits so the first-underscore split is unambiguous.

**Link on a verified email, during pre sign-up.** AWS documents `AdminLinkProviderForUser` from the pre sign-up trigger, before the federated profile is created. The function returns the event after a successful link. It does not fail the request just to force a second click. A profile that already exists for that provider subject must be deleted before it can be linked; Cognito does not merge two existing profiles. At most five federated identities can be linked to one user.

**SAML email is an explicit trust.** Okta and Google must assert `email_verified=true`. Entra has no standard claim of that name. `entra_trust_email_claim` defaults to true so a workforce SAML assertion can link when the claim is absent. An explicit false value still refuses the link. See Security notes.

**Groups in the token are not group membership writes.** IdP group attributes are mapped to `custom:idp_groups`. The pre token function copies allowlisted names into `cognito:groups` for that token only. It does not call `AdminAddUserToGroup`. Example pool groups (`admins`, `engineers`, `readers`) are created empty. `roles` is an application claim derived from `group_role_map`. It is not `cognito:roles`, which Cognito reserves for IAM role ARNs on groups. This module attaches no such ARNs.

**Python functions, unzipped of dependencies.** The Lambda Python 3.12 runtime includes boto3. Terraform zips the single source file with the archive provider. There is no vendored SDK in git.

**The sample checks JWTs itself.** A redirect back to the callback is not authentication. The app exchanges the code, then checks RS256 against the pool JWKS, plus `iss`, `exp`, `token_use`, the ID token `aud`, the access token `client_id`, and the `nonce`.

## Security notes

Linking a federated identity to a native user lets the IdP sign in as that user. AWS’s own warning on `AdminLinkProviderForUser` applies: only do this for IdPs and attributes you trust. Automatic linking on email is convenient and it is also an account-takeover path if an IdP will assert someone else’s address.

* Okta and Google must send `email_verified=true`. The native user must be `CONFIRMED`, and that user’s `email_verified` attribute must be `true`.
* Two confirmed native users with the same verified email stop the sign-in. Email is required, and it is not an alias or the username, so Cognito will still store that address on more than one profile. The link function is what rejects the ambiguous match.
* Entra is trusted for email only because you configured that SAML provider. Keep assignment required, and source the email claim from directory data rather than a user-editable field. Set `entra_trust_email_claim` to false if you have no such trust.
* `deny_unverified_email` defaults to false. Untrusted assertions are then separate federated users, not linked ones. Set it to true to reject those sign-ins instead.
* The IdP group allowlist defaults to `admins`, `engineers`, and `readers`. Pool groups already assigned on the user are kept. An empty allowlist copies every IdP group into the token. An IdP can assert any group it wants; the allowlist is the application’s filter.
* IdP-initiated SAML is off (`IDPInit=false`). A sign-in that starts at Entra does not carry the sample app’s `state` value.
* The sample stores the refresh token in process memory and the session id in an `HttpOnly`, `SameSite=Lax` cookie. It does not put tokens in the browser. Sign-out calls `/oauth2/revoke` for the refresh token when there is one, then redirects to Cognito `/logout`. Cognito documents that `/logout` ends the managed-login session and does not by itself revoke already issued tokens, and that it does not sign the user out of an OIDC or social IdP. SAML single logout runs only when `IDPSignout` is true and the metadata has a logout endpoint. This module turns `IDPSignout` on by default.
* Revoked or expired tokens are not a substitute for short lifetimes. The app client sets the ID and access tokens to 60 minutes and the refresh token to 30 days. Change those for a real application.
* Token revocation is enabled. `prevent_user_existence_errors` is enabled.
* Self-service sign-up is closed (`allow_admin_create_user_only`). Federated first sign-in can still create a profile. That is Cognito’s just-in-time behavior, not the `SignUp` API.
* MFA defaults to off so a demo is not blocked on a second factor. Set `mfa_configuration` to `OPTIONAL` or `ON` to require TOTP. SMS MFA is not configured.
* Client secrets that you do pass in are marked sensitive and are still written to Terraform state, because that is where Cognito stores the IdP client secret. Use an encrypted remote state backend. Do not commit `terraform.tfvars`.
* The pre sign-up role can call `ListUsers` and `AdminLinkProviderForUser` on any user pool in the account. The ARN cannot be limited to this pool without a Terraform cycle through `lambda_config`. The Lambda resource policy still allows only this pool to invoke the functions.
* The triggers log decisions, not email addresses, subjects, or tokens. The sample page shows claims, which can contain personal data, on a machine you control.
* Prefix-domain parent names are on the public suffix list, so cookies are not shared across pools. That is browser isolation, not a reason to skip a custom domain when users see the host.

A higher-assurance link would require the person to sign in as the native user before the federated identity is attached. Cognito managed login does not include that step. This demo does the documented automatic link and fails closed when the match is ambiguous.

## Layout

| Path | What it is |
| --- | --- |
| `infra/` | User pool, prefix domain, IdPs, app client, groups, and both Lambda functions |
| `lambdas/pre_sign_up/` | `AdminLinkProviderForUser` trigger |
| `lambdas/pre_token_generation/` | Group and role claims |
| `sample-app/` | Express app: managed login, `idp_identifier`, JWT checks |
| `docs/okta.md` | Okta OIDC setup |
| `docs/entra.md` | Entra SAML setup |
| `docs/google.md` | Optional Google provider |
| `docs/architecture.md` | Endpoints, link rules, and claims |

## Deploy the reference stack

Requires Terraform 1.5 or newer and an AWS provider 5.83 through 6.x, plus credentials for the account you are using. From a clean clone the IdP flags are false.

```bash
cd infra
terraform init
cp terraform.tfvars.example terraform.tfvars
# Edit domain_prefix. It is globally unique inside the Cognito prefix namespace.
terraform plan
terraform apply
```

`domain_prefix` has no default because two people cannot claim the same prefix. Callback and logout URLs default to `http://localhost:3000/callback` and `http://localhost:3000/`.

When you are ready for an IdP, export the secret instead of writing it into a file:

```bash
export TF_VAR_enable_okta=true
export TF_VAR_okta_issuer_url='https://your-org.okta.com/oauth2/default'
export TF_VAR_okta_client_id='...'
export TF_VAR_okta_client_secret='...'
```

Entra and Google are the same pattern. The IdP-side clicks are in [docs/okta.md](docs/okta.md), [docs/entra.md](docs/entra.md), and [docs/google.md](docs/google.md). Register these URLs with the upstream provider:

* OIDC redirect, Okta and Google: `https://<prefix>.auth.<region>.amazoncognito.com/oauth2/idpresponse`
* SAML ACS, Entra: `https://<prefix>.auth.<region>.amazoncognito.com/saml2/idpresponse`
* SAML entity ID: `urn:amazon:cognito:sp:<user-pool-id>`

Outputs `saml_acs_url`, `oidc_redirect_url`, and `sp_entity_id` print the concrete values.

### Native user to link against

Linking only targets a confirmed user whose email Cognito has already marked verified. With admin-only creation:

```bash
aws cognito-idp admin-create-user \
  --user-pool-id "$(terraform output -raw user_pool_id)" \
  --username ada \
  --user-attributes Name=email,Value=ada@example.com Name=email_verified,Value=true \
  --message-action SUPPRESS

aws cognito-idp admin-set-user-password \
  --user-pool-id "$(terraform output -raw user_pool_id)" \
  --username ada \
  --password '<a password that meets the pool policy>' \
  --permanent
```

Optional group membership is separate from the IdP claim:

```bash
aws cognito-idp admin-add-user-to-group \
  --user-pool-id "$(terraform output -raw user_pool_id)" \
  --username ada \
  --group-name engineers
```

The email in the native profile must match the IdP email exactly, including case. `ListUsers` is doing an exact attribute filter.

If this person has already signed in through that IdP, Cognito already has a profile named `<ProviderName>_<subject>`. Delete that profile before linking. The pre sign-up trigger does not run again for an identity that already has a profile.

## Run the sample app

```bash
cd sample-app
cp .env.example .env
# Replace the placeholders with `terraform output sample_app_env`.
npm install
npm start
```

Open `http://localhost:3000/`. **Continue with okta** or **Continue with entra** sends `idp_identifier`. **Continue with Google** sends `identity_provider`. **Managed login** sends neither. The page after the callback shows verified claims, not the raw tokens.

`COGNITO_DOMAIN` is the hostname only. JWT checks use `AWS_REGION` and `USER_POOL_ID` to build `https://cognito-idp.<region>.amazonaws.com/<user-pool-id>`.

The session store is the Node process. Restarting the app signs everyone out locally. That is deliberate for a demo.

## Tests

```bash
python -m pip install -r requirements-dev.txt
python -m pytest
npm test --prefix sample-app
terraform -chdir=infra fmt -check
terraform -chdir=infra init -backend=false
terraform -chdir=infra validate
```

`make test` runs the Python and Node suites. GitHub Actions runs those plus `terraform validate`. The Python tests cover link decisions, the SAML email-trust rule, ambiguous matches, and both pre token event shapes. The Node tests cover PKCE, the authorize query, JWT rejection cases, and the HTTP flow against a local JWKS.

## Documentation this module follows

Checked against the current Amazon Cognito guides, not against a live account in CI:

* [Linking federated users to an existing user profile](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-identity-federation-consolidate-users.html)
* [AdminLinkProviderForUser](https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminLinkProviderForUser.html)
* [Pre sign-up Lambda trigger](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-sign-up.html)
* [Pre token generation Lambda trigger](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html)
* [Identity provider and relying party endpoints](https://docs.aws.amazon.com/cognito/latest/developerguide/federation-endpoints.html)
* [The authorize endpoint](https://docs.aws.amazon.com/cognito/latest/developerguide/authorization-endpoint.html), including `idp_identifier` and `identity_provider`
* [SAML IdP names and identifiers](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-managing-saml-idp-naming.html)
* [SAML session initiation](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-SAML-session-initiation.html)
* [Using SAML identity providers](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-saml-idp.html)
* [Using OIDC identity providers](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-oidc-idp.html)
* [Mapping IdP attributes](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-specifying-attribute-mapping.html)
* [Verifying a JSON web token](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-tokens-verifying-a-jwt.html)
* [Token endpoint](https://docs.aws.amazon.com/cognito/latest/developerguide/token-endpoint.html)
* [Logout endpoint](https://docs.aws.amazon.com/cognito/latest/developerguide/logout-endpoint.html)

## License

[MIT](LICENSE).
