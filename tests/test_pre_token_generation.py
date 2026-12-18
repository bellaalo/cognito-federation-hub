import importlib.util
import json
from pathlib import Path

MODULE_PATH = (
    Path(__file__).resolve().parents[1]
    / "lambdas"
    / "pre_token_generation"
    / "pre_token_generation.py"
)


def load_module():
    spec = importlib.util.spec_from_file_location("pre_token_generation", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pre_token = load_module()


def _event(version="2", groups=None, idp_groups=None, iam_roles=None, preferred_role=None):
    attributes = {"email": "ada@example.com"}
    if idp_groups is not None:
        attributes["custom:idp_groups"] = idp_groups
    group_config = {"groupsToOverride": groups or []}
    if iam_roles is not None:
        group_config["iamRolesToOverride"] = iam_roles
    if preferred_role is not None:
        group_config["preferredRole"] = preferred_role
    return {
        "version": version,
        "triggerSource": "TokenGeneration_HostedAuth",
        "request": {
            "userAttributes": attributes,
            "groupConfiguration": group_config,
            "scopes": ["openid", "email", "profile"],
        },
        "response": {},
    }


def _configure(monkeypatch, allowlist="admins,engineers,readers"):
    monkeypatch.setenv(
        "GROUP_ROLE_MAP",
        json.dumps({"admins": "admin", "engineers": "engineer", "readers": "reader"}),
    )
    if allowlist is None:
        monkeypatch.delenv("IDP_GROUP_ALLOWLIST", raising=False)
    else:
        monkeypatch.setenv("IDP_GROUP_ALLOWLIST", allowlist)


def test_v2_adds_roles_to_both_tokens_and_merges_groups(monkeypatch):
    _configure(monkeypatch)
    event = _event(groups=["readers"], idp_groups="[engineers,contractors]")
    pre_token.handler(event, None)
    details = event["response"]["claimsAndScopeOverrideDetails"]
    assert details["idTokenGeneration"]["claimsToAddOrOverride"] == {"roles": ["engineer", "reader"]}
    assert details["accessTokenGeneration"]["claimsToAddOrOverride"] == {"roles": ["engineer", "reader"]}
    assert "scopesToAdd" not in details["accessTokenGeneration"]
    assert details["groupOverrideDetails"]["groupsToOverride"] == ["engineers", "readers"]
    assert "claimsOverrideDetails" not in event["response"]


def test_pool_groups_survive_the_idp_allowlist(monkeypatch):
    _configure(monkeypatch, allowlist="engineers")
    event = _event(groups=["billing"], idp_groups="[engineers,billing]")
    pre_token.handler(event, None)
    groups = event["response"]["claimsAndScopeOverrideDetails"]["groupOverrideDetails"]["groupsToOverride"]
    assert groups == ["billing", "engineers"]


def test_v1_roles_claim_is_a_string_and_uses_the_v1_container(monkeypatch):
    _configure(monkeypatch)
    event = _event(version="1", groups=["admins"])
    pre_token.handler(event, None)
    details = event["response"]["claimsOverrideDetails"]
    assert details["claimsToAddOrOverride"] == {"roles": "admin"}
    assert details["groupOverrideDetails"]["groupsToOverride"] == ["admins"]
    assert "claimsAndScopeOverrideDetails" not in event["response"]


def test_iam_role_fields_are_copied_and_not_invented(monkeypatch):
    _configure(monkeypatch)
    role = "arn:aws:iam::123456789012:role/example"
    event = _event(groups=["readers"], iam_roles=[role], preferred_role=role)
    pre_token.handler(event, None)
    override = event["response"]["claimsAndScopeOverrideDetails"]["groupOverrideDetails"]
    assert override["iamRolesToOverride"] == [role]
    assert override["preferredRole"] == role
    claims = event["response"]["claimsAndScopeOverrideDetails"]["idTokenGeneration"]["claimsToAddOrOverride"]
    assert "cognito:roles" not in claims
    assert "cognito:preferred_role" not in claims


def test_non_string_preferred_role_is_not_echoed(monkeypatch):
    _configure(monkeypatch)
    event = _event(groups=["readers"], preferred_role=["arn:aws:iam::123456789012:role/example"])
    pre_token.handler(event, None)
    override = event["response"]["claimsAndScopeOverrideDetails"]["groupOverrideDetails"]
    assert "preferredRole" not in override


def test_cognito_multivalue_encoding_is_decoded():
    assert pre_token.parse_idp_groups("[admins,Contractors%20Team]") == [
        "admins",
        "Contractors Team",
    ]
    assert pre_token.parse_idp_groups('["admins","readers"]') == ["admins", "readers"]
    assert pre_token.parse_idp_groups("engineers") == ["engineers"]
    assert pre_token.parse_idp_groups("[]") == []
    assert pre_token.parse_idp_groups(None) == []
    assert pre_token.parse_idp_groups("  ") == []


def test_empty_role_map_omits_the_claim(monkeypatch):
    monkeypatch.setenv("GROUP_ROLE_MAP", "")
    monkeypatch.setenv("IDP_GROUP_ALLOWLIST", "")
    event = _event(groups=["readers"])
    pre_token.handler(event, None)
    claims = event["response"]["claimsAndScopeOverrideDetails"]["idTokenGeneration"]["claimsToAddOrOverride"]
    assert claims == {}
    assert event["response"]["claimsAndScopeOverrideDetails"]["groupOverrideDetails"]["groupsToOverride"] == [
        "readers"
    ]


def test_invalid_role_map_fails_closed(monkeypatch):
    monkeypatch.setenv("GROUP_ROLE_MAP", "[\"not-an-object\"]")
    try:
        pre_token.handler(_event(groups=["readers"]), None)
    except Exception as exc:
        assert str(exc) == pre_token.GENERIC_FAILURE
    else:
        raise AssertionError("expected invalid configuration to fail")


def test_group_cap_is_deterministic(monkeypatch):
    monkeypatch.setenv("GROUP_ROLE_MAP", "")
    monkeypatch.delenv("IDP_GROUP_ALLOWLIST", raising=False)
    names = [f"g{index:03d}" for index in range(pre_token.MAX_GROUPS + 5)]
    event = _event(idp_groups=",".join(names))
    pre_token.handler(event, None)
    groups = event["response"]["claimsAndScopeOverrideDetails"]["groupOverrideDetails"]["groupsToOverride"]
    assert groups == sorted(names)[: pre_token.MAX_GROUPS]
