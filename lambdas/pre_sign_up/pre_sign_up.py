"""Pre sign-up trigger that links a federated identity to an existing user.

Amazon Cognito invokes ``PreSignUp_ExternalProvider`` immediately before it
creates a profile for a first-time federated sign-in. This function calls
``AdminLinkProviderForUser`` so that sign-in continues as the existing native
user instead of creating a second profile.

Behavior this function relies on, from the current Cognito documentation:

* Linking from this trigger is a documented extension point:
  https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-identity-federation-consolidate-users.html
* ``SourceUser.ProviderAttributeName`` is ``Cognito_Subject``. Cognito parses
  the IdP subject, and for social IdPs that attribute name is required:
  https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminLinkProviderForUser.html
* The generated username is ``<provider name>_<subject>``. In a
  case-insensitive pool Cognito lowercases that entire username, including
  the subject, so this repository keeps the pool case sensitive:
  https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-specifying-attribute-mapping.html
* At most five federated identities can be linked to one profile.

The function returns the event after a successful link. It does not raise
solely to force a second sign-in attempt.
"""

from __future__ import annotations

import logging
import os

logger = logging.getLogger(__name__)

MAX_LIST_PAGES = 10
GENERIC_FAILURE = "Sign-in could not be completed."


def handler(event, context, client=None):
    """Lambda entry point. ``client`` is injectable for tests."""
    trigger = event.get("triggerSource", "")
    if trigger != "PreSignUp_ExternalProvider":
        return event

    parsed = parse_federated_username(
        event.get("userName", ""),
        _csv_env("LINKABLE_PROVIDERS"),
    )
    if parsed is None:
        logger.info("federated username did not match a configured provider")
        return event
    provider_name, subject = parsed

    attributes = (event.get("request") or {}).get("userAttributes") or {}
    email = str(attributes.get("email") or "").strip()
    if not email_assertion_is_trusted(
        provider_name,
        attributes,
        set(_csv_env("EMAIL_TRUSTED_PROVIDERS")),
    ):
        if _flag("DENY_UNVERIFIED_EMAIL"):
            logger.info("denying federated sign-up without a trusted email")
            raise Exception(GENERIC_FAILURE)
        logger.info("skipping link because the email assertion is not trusted")
        return event

    if not email:
        logger.info("skipping link because the IdP did not send an email")
        return event

    try:
        cognito = client or _default_client()
        matches = eligible_usernames(
            list_users_by_email(cognito, event["userPoolId"], email)
        )
    except ValueError:
        logger.info("refusing to query Cognito with an unsupported email value")
        raise Exception(GENERIC_FAILURE) from None
    except Exception as exc:
        if _error_code(exc):
            logger.error("ListUsers failed: %s", _error_code(exc))
            raise Exception(GENERIC_FAILURE) from None
        raise

    if not matches:
        logger.info("no confirmed native user to link")
        return event
    if len(matches) > 1:
        logger.info("refusing to link because more than one native user matched")
        raise Exception(GENERIC_FAILURE)

    try:
        cognito.admin_link_provider_for_user(
            UserPoolId=event["userPoolId"],
            DestinationUser={
                "ProviderName": "Cognito",
                "ProviderAttributeValue": matches[0],
            },
            SourceUser={
                "ProviderName": provider_name,
                "ProviderAttributeName": "Cognito_Subject",
                "ProviderAttributeValue": subject,
            },
        )
    except Exception as exc:
        if _error_code(exc) == "AliasExistsException":
            logger.info("provider identity is already linked")
            return event
        logger.error("AdminLinkProviderForUser failed: %s", _error_code(exc) or type(exc).__name__)
        raise Exception(GENERIC_FAILURE) from None

    logger.info("linked federated identity to an existing native user")
    return event


def parse_federated_username(user_name, providers):
    """Return ``(provider name, subject)`` using the longest configured prefix.

    Provider names cannot contain ``_`` (Cognito's provider-name pattern).
    The subject can, so the split is on the configured prefix rather than the
    first underscore alone. Matching is case sensitive on purpose.
    """
    if not user_name or not providers:
        return None
    for provider in sorted(set(providers), key=len, reverse=True):
        prefix = provider + "_"
        if user_name.startswith(prefix):
            subject = user_name[len(prefix) :]
            if subject:
                return provider, subject
    return None


def email_assertion_is_trusted(provider_name, attributes, trusted_providers):
    """Decide whether this IdP assertion may be used as a link key.

    OIDC and social providers must send the string ``email_verified=true``.
    A SAML provider listed in ``EMAIL_TRUSTED_PROVIDERS`` may omit that claim,
    because SAML has no standard equivalent, but an explicit false value is
    never trusted.
    """
    verified = str(attributes.get("email_verified") or "").strip().lower()
    if verified == "true":
        return True
    if verified in {"false", "0", "no"}:
        return False
    return verified == "" and provider_name in trusted_providers


def eligible_usernames(users):
    """Usernames of confirmed native users whose email Cognito has verified."""
    found = []
    for user in users:
        if user.get("UserStatus") != "CONFIRMED":
            continue
        if _attribute(user, "email_verified") != "true":
            continue
        username = user.get("Username")
        if username:
            found.append(username)
    return found


def list_users_by_email(client, user_pool_id, email):
    users = []
    token = None
    for _ in range(MAX_LIST_PAGES):
        kwargs = {
            "UserPoolId": user_pool_id,
            "Filter": email_filter(email),
            "Limit": 60,
        }
        if token:
            kwargs["PaginationToken"] = token
        page = client.list_users(**kwargs)
        users.extend(page.get("Users") or [])
        token = page.get("PaginationToken")
        if not token:
            break
    return users


def email_filter(email):
    """Build a Cognito ListUsers filter. Reject values that break the syntax."""
    if not email or len(email) > 320 or any(character in email for character in '"\\\r\n\t'):
        raise ValueError("unsupported email")
    return f'email = "{email}"'


def _attribute(user, name):
    for item in user.get("Attributes") or []:
        if item.get("Name") == name:
            return item.get("Value")
    return None


def _csv_env(name):
    return [part.strip() for part in os.environ.get(name, "").split(",") if part.strip()]


def _flag(name):
    return os.environ.get(name, "").strip().lower() == "true"


def _error_code(exc):
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        return (response.get("Error") or {}).get("Code", "")
    return ""


def _default_client():
    import boto3

    return boto3.client("cognito-idp")
