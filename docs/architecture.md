# Architecture

This is a reference design for an Amazon Cognito user pool used as a federation hub. The pool is the application’s OpenID Connect provider. Okta (OIDC), Microsoft Entra ID (SAML 2.0), and optional Google sign-in are upstream identity providers. The sample application only talks to Cognito.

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

`idp_identifier` does not render the managed login chooser. Cognito’s authorize endpoint redirects straight to the matching SAML or OIDC provider. Omitting the hint is what shows managed login. Google is a social provider, so the sample selects it with `identity_provider=Google` instead of `idp_identifier`.

## Endpoints

| Purpose | URL |
| --- | --- |
| Authorize (app to Cognito) | `https://<prefix>.auth.<region>.amazoncognito.com/oauth2/authorize` |
| Token | `https://<prefix>.auth.<region>.amazoncognito.com/oauth2/token` |
| Revoke | `https://<prefix>.auth.<region>.amazoncognito.com/oauth2/revoke` |
| Managed login sign-out | `https://<prefix>.auth.<region>.amazoncognito.com/logout` |
| OIDC IdP redirect (Okta, Google) | `https://<prefix>.auth.<region>.amazoncognito.com/oauth2/idpresponse` |
| SAML ACS (Entra) | `https://<prefix>.auth.<region>.amazoncognito.com/saml2/idpresponse` |
| SAML logout | `https://<prefix>.auth.<region>.amazoncognito.com/saml2/logout` |
| JWT issuer and JWKS | `https://cognito-idp.<region>.amazonaws.com/<user-pool-id>` |

The issuer is not the prefix domain. The sample rejects a token whose `iss` is the managed-login host.

## Link decision

On `PreSignUp_ExternalProvider` only:

1. Parse `<ProviderName>_<subject>` with the configured provider names. The match is case sensitive, and the subject keeps any underscores.
2. Require a non-empty `email`.
3. Trust the address when `email_verified` is the string `true`. A configured SAML provider may omit that claim. An explicit false value is never trusted.
4. `ListUsers` for that exact email. Keep users whose status is `CONFIRMED` and whose `email_verified` attribute is `true`.
5. Zero matches: return the event and let Cognito create a separate federated profile.
6. More than one match: fail the sign-in.
7. One match: `AdminLinkProviderForUser` with `DestinationUser.ProviderName=Cognito` and `SourceUser.ProviderAttributeName=Cognito_Subject`.
8. `AliasExistsException` is treated as already linked. Any other link error fails the sign-in.

Later sign-ins of a linked identity do not invoke pre sign-up. They do invoke pre token generation.

## Token claims

The pre token function:

* Copies pool groups already on the user.
* Parses `custom:idp_groups`, including Cognito’s `[group-a,group-b]` multi-value form.
* Drops IdP groups that are not on `idp_group_allowlist`, when that list is non-empty. It does not drop pool groups.
* Writes the result to `groupOverrideDetails`, which replaces `cognito:groups` in both tokens.
* Copies `iamRolesToOverride` and a string `preferredRole` through. It does not create IAM roles.
* Adds an application `roles` claim from `group_role_map`. On a version 2 or 3 event the value is an array on both tokens. On a version 1 event it is a single space-separated string on the ID token.

`cognito:roles` remains Cognito’s claim for IAM role ARNs attached to groups. The `roles` claim is the application role and is a different name on purpose.
