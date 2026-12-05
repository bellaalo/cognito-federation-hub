"""Pre token generation trigger that adds application group and role claims.

The user pool in this repository requests trigger version ``V2_0`` (or
optionally ``V3_0``). Those versions take custom claims for both the ID token
and the access token under ``claimsAndScopeOverrideDetails``. Version ``V1_0``
can change the ID token and the ``cognito:groups`` claim; this function still
answers a version 1 event so the contract is covered by tests.

Documented response shape:
https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html

Group membership in the token is replaced by ``groupOverrideDetails``. This
function copies the user's existing pool groups and IAM role fields, then
adds IdP groups parsed from ``custom:idp_groups``. It does not invent IAM
role ARNs. ``cognito:roles`` and ``cognito:preferred_role`` stay under
Cognito's group-role fields. Application roles are a separate ``roles`` claim.

Multi-value IdP attributes arrive as one bracketed, comma-delimited,
URL-encoded string:
https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-specifying-attribute-mapping.html
"""

from __future__ import annotations

import json
import logging
import os
from urllib.parse import unquote

logger = logging.getLogger(__name__)

# Application guard so a very large IdP assertion cannot inflate the token.
# This is not an Amazon Cognito service quota.
MAX_GROUPS = 100
GENERIC_FAILURE = "Token customization failed."


def handler(event, context):
    """Lambda entry point. Mutates and returns the Cognito event."""
    try:
        role_map = load_role_map()
        allowlist = load_allowlist()
    except ValueError:
        logger.error("GROUP_ROLE_MAP is not a JSON object of strings")
        raise Exception(GENERIC_FAILURE) from None

    request = event.get("request") or {}
    attributes = request.get("userAttributes") or {}
    group_config = request.get("groupConfiguration") or {}

    pool_groups = _strings(group_config.get("groupsToOverride"))
    idp_groups = parse_idp_groups(
        attributes.get(os.environ.get("IDP_GROUPS_ATTRIBUTE", "custom:idp_groups"))
    )
    if allowlist is not None:
        idp_groups = [group for group in idp_groups if group in allowlist]

    groups = _deduped(pool_groups + idp_groups)
    if len(groups) > MAX_GROUPS:
        logger.info("truncating groups from %s to %s", len(groups), MAX_GROUPS)
        groups = groups[:MAX_GROUPS]

    roles = _deduped(role_map[group] for group in groups if group in role_map)
    _write_response(
        event,
        groups=groups,
        roles=roles,
        iam_roles=_strings(group_config.get("iamRolesToOverride")),
        preferred_role=_preferred_role(group_config.get("preferredRole")),
    )
    return event


def load_role_map():
    raw = os.environ.get("GROUP_ROLE_MAP", "").strip()
    if not raw:
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict) or any(
        not isinstance(key, str) or not key or not isinstance(value, str) or not value
        for key, value in parsed.items()
    ):
        raise ValueError("invalid GROUP_ROLE_MAP")
    return parsed


def load_allowlist():
    """Return a set of allowed IdP groups, or None when filtering is off."""
    raw = os.environ.get("IDP_GROUP_ALLOWLIST", "").strip()
    if not raw:
        return None
    return {part.strip() for part in raw.split(",") if part.strip()}


def parse_idp_groups(raw):
    """Parse one IdP group attribute value into a list of group names.

    Accepts the Cognito multi-value form ``[a,b]``, a JSON array, a comma
    separated list, or a single value. Values are URL-decoded.
    """
    if raw is None:
        return []
    text = str(raw).strip()
    if not text:
        return []
    if text.startswith("[") and text.endswith("]"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, list):
            return [unquote(str(item)).strip() for item in parsed if str(item).strip()]
        inner = text[1:-1].strip()
        if not inner:
            return []
        return _split_groups(inner)
    if "," in text:
        return _split_groups(text)
    decoded = unquote(text).strip()
    return [decoded] if decoded else []


def _split_groups(text):
    groups = []
    for piece in text.split(","):
        value = unquote(piece).strip().strip('"')
        if value:
            groups.append(value)
    return groups


def _write_response(event, groups, roles, iam_roles, preferred_role):
    group_override = {
        "groupsToOverride": groups,
        "iamRolesToOverride": iam_roles,
    }
    if preferred_role:
        group_override["preferredRole"] = preferred_role

    if _is_v1(event):
        claims = {"roles": " ".join(roles)} if roles else {}
        event["response"] = {
            "claimsOverrideDetails": {
                "claimsToAddOrOverride": claims,
                "groupOverrideDetails": group_override,
            }
        }
        return

    claims = {"roles": roles} if roles else {}
    event["response"] = {
        "claimsAndScopeOverrideDetails": {
            "idTokenGeneration": {"claimsToAddOrOverride": claims},
            "accessTokenGeneration": {"claimsToAddOrOverride": claims},
            "groupOverrideDetails": group_override,
        }
    }


def _is_v1(event):
    return str(event.get("version", "2")) in {"1", "V1_0"}


def _preferred_role(value):
    if isinstance(value, str) and value.strip():
        return value
    return None


def _strings(values):
    if not isinstance(values, list):
        return []
    return [item for item in values if isinstance(item, str) and item]


def _deduped(values):
    seen = set()
    ordered = []
    for value in values:
        if value not in seen:
            seen.add(value)
            ordered.append(value)
    return sorted(ordered)
