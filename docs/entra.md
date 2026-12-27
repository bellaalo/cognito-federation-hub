# Configure Microsoft Entra ID

Entra ID is a SAML 2.0 identity provider. Cognito is the service provider. The sample app never posts to Entra. The hub design is in [architecture.md](architecture.md). Deploy steps are in the [README](../README.md).

Use these Terraform outputs:

| Entra field | Value |
| --- | --- |
| Identifier (Entity ID) | `sp_entity_id`, shaped `urn:amazon:cognito:sp:<user-pool-id>` |
| Reply URL (Assertion Consumer Service URL) | `saml_acs_url`, shaped `https://<prefix>.auth.<region>.amazoncognito.com/saml2/idpresponse` |
| Logout URL, if you configure SAML single logout | `saml_slo_url`, shaped `https://<prefix>.auth.<region>.amazoncognito.com/saml2/logout` |

The default module sets `IDPInit` to `false`. Entra must not be asked to start sign-in on its own while that flag is false. Users start at the sample app, which sends them to Cognito with `idp_identifier=entra`.

## 1. Create a non-gallery enterprise application

1. Open the Microsoft Entra admin center.
2. Go to **Identity** > **Applications** > **Enterprise applications** > **New application** > **Create your own application**.
3. Name the application.
4. Choose **Integrate any other application you don't find in the gallery (Non-gallery)**.
5. Create it.

## 2. Turn on SAML and set the Cognito URLs

1. Open the application, then **Single sign-on**, and choose **SAML**.
2. Edit **Basic SAML Configuration**.
3. Set **Identifier (Entity ID)** to `urn:amazon:cognito:sp:<user-pool-id>`.
4. Set **Reply URL** to `https://<prefix>.auth.<region>.amazoncognito.com/saml2/idpresponse`. Cognito accepts the SAML `POST` binding on that URL.
5. Leave **Sign on URL** empty while IdP-initiated sign-in is disabled. A sign-on URL makes Entra offer an application sign-in that posts an unsolicited SAML response.
6. Save.

To allow IdP-initiated sign-in later, set `entra_idp_initiated_sign_in = true` and only then set a sign-on URL. Unsolicited SAML responses are easier to misuse than a sign-in that started at Cognito with a `state` value. This reference leaves that path off.

## 3. Choose a stable NameID and a real email

Cognito uses the SAML `NameID` as the subject inside the federated username (`EntraID_<NameID>`). Pick a value that does not change when a person’s display name or mail nickname changes. `user.objectid` is the usual stable choice. The default `user.userprincipalname` works until the UPN changes, at which point Cognito treats the person as a new subject.

1. Edit **Attributes & Claims**.
2. Open **Unique User Identifier (Name ID)** and set the source attribute.
3. Set the email claim `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` to the attribute that actually contains the address you store in Cognito. Entra’s default source is `user.mail`. Cloud-only users often have an empty `mail` and a populated UPN. If mail is empty, federation fails with `attributes required: [email]` because this pool requires email. Either populate `mail`, or source that claim from `user.userprincipalname` when the UPN is the email.
4. Leave given name and surname on the default URI claims. The module maps:
   * `given_name` from `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname`
   * `family_name` from `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname`

SAML has no standard `email_verified` claim. This module does not ask you to invent one. With `entra_trust_email_claim` at its default `true`, the pre sign-up function may link this provider on the mapped email when the assertion simply does not contain `email_verified`. If a claim of that name is present and false, it will not link. Treat that as a trust decision: anyone who can make this Entra application assert an email can be linked to the native user who already owns it. Keep **Assignment required** turned on, and do not point the email claim at an attribute the user can edit freely.

## 4. Release group names the allowlist can match

1. In **Attributes & Claims**, add a group claim.
2. Select **Groups assigned to the application** so the assertion stays limited to groups you attached to this app.
3. For the source attribute, prefer **Cloud-only group display names** (or `sAMAccountName` for groups synchronized from Active Directory) when those names are `admins`, `engineers`, and `readers`.
4. Keep the claim’s default name, `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`. That URI is the default value of `entra_attribute_mapping` for `custom:idp_groups`. If you emit a different claim name, change the mapping.
5. Do not expect object IDs to match the allowlist. They will be dropped, and no application role will be added for them.

Cognito stores every value of a multi-value SAML attribute as one string such as `[engineers,readers]`, with URL-encoding for characters outside a small set. The pre token function decodes that string. It then keeps IdP groups named on `idp_group_allowlist` and maps those names through `group_role_map`.

## 5. Require assignment and copy the metadata URL

1. Open the enterprise application’s **Properties** and set **Assignment required?** to **Yes**.
2. Open **Users and groups** and assign the users, and the groups whose names should appear in the token.
3. Return to **Single sign-on** > **SAML** and copy **App Federation Metadata Url**.
4. Pass that URL as `entra_metadata_url`. Do not vendor the XML into git. Cognito accepts `MetadataURL` and reads the document itself.

```bash
export TF_VAR_enable_entra=true
export TF_VAR_entra_metadata_url='https://login.microsoftonline.com/<tenant-id>/federationmetadata/2007-06/federationmetadata.xml?appid=<app-id>'
```

The metadata URL is not a client secret, but it identifies the tenant and the enterprise app. Keep it in `TF_VAR_` or a gitignored `terraform.tfvars` file.

## 6. Sign-in check

1. Apply Terraform. `idp_identifiers` defaults to `entra`.
2. Create the native user as described in the [README](../README.md), with the same email the SAML assertion will send and with `email_verified=true` on that native user.
3. In the sample app, choose **Continue with entra**.
4. Entra should authenticate the user and post back to `/saml2/idpresponse`. The app then shows the native user’s `sub` when linking succeeded, plus any allowed groups and the `roles` claim.

`redirect_mismatch` and similar OAuth errors on the way back to the sample app mean the sample’s callback URL is not on the app client. A SAML error at Entra usually means the reply URL or the entity ID does not match the outputs.

Signing of AuthnRequests is left off. Turning on `RequestSigningAlgorithm` requires Entra to trust Cognito’s signing certificate, which this reference does not configure. Encrypted assertions are also left off.
