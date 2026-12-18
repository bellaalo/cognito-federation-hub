import importlib.util
from pathlib import Path

MODULE_PATH = (
    Path(__file__).resolve().parents[1] / "lambdas" / "pre_sign_up" / "pre_sign_up.py"
)


def load_module():
    spec = importlib.util.spec_from_file_location("pre_sign_up", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pre_sign_up = load_module()


class FakeCognito:
    def __init__(self, users, link_error=None, pages=None):
        self.users = users
        self.link_error = link_error
        self.pages = pages
        self.filters = []
        self.link_calls = []

    def list_users(self, **kwargs):
        self.filters.append(kwargs["Filter"])
        if self.pages is not None:
            token = kwargs.get("PaginationToken")
            index = 0 if token is None else int(token)
            return self.pages[index]
        return {"Users": self.users}

    def admin_link_provider_for_user(self, **kwargs):
        if self.link_error is not None:
            raise self.link_error
        self.link_calls.append(kwargs)


class CodedError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code, "Message": "redacted"}}


def _user(username, status="CONFIRMED", email_verified="true"):
    return {
        "Username": username,
        "UserStatus": status,
        "Attributes": [
            {"Name": "email", "Value": "ada@example.com"},
            {"Name": "email_verified", "Value": email_verified},
        ],
    }


def _event(trigger="PreSignUp_ExternalProvider", user_name="Okta_subject-1", email="ada@example.com", verified="true"):
    attributes = {"email": email}
    if verified is not None:
        attributes["email_verified"] = verified
    return {
        "triggerSource": trigger,
        "userPoolId": "us-east-1_EXAMPLE",
        "userName": user_name,
        "request": {"userAttributes": attributes},
        "response": {},
    }


def _configure(monkeypatch, trusted="EntraID"):
    monkeypatch.setenv("LINKABLE_PROVIDERS", "Okta,EntraID,Google")
    monkeypatch.setenv("EMAIL_TRUSTED_PROVIDERS", trusted)
    monkeypatch.delenv("DENY_UNVERIFIED_EMAIL", raising=False)


def test_native_sign_up_is_ignored(monkeypatch):
    _configure(monkeypatch)
    client = FakeCognito([_user("ada")])
    event = _event(trigger="PreSignUp_SignUp", user_name="ada")
    assert pre_sign_up.handler(event, None, client=client) is event
    assert client.link_calls == []
    assert client.filters == []


def test_links_oidc_user_when_email_is_verified(monkeypatch):
    _configure(monkeypatch)
    client = FakeCognito([_user("ada")])
    event = _event()
    assert pre_sign_up.handler(event, None, client=client) is event
    assert client.link_calls == [
        {
            "UserPoolId": "us-east-1_EXAMPLE",
            "DestinationUser": {
                "ProviderName": "Cognito",
                "ProviderAttributeValue": "ada",
            },
            "SourceUser": {
                "ProviderName": "Okta",
                "ProviderAttributeName": "Cognito_Subject",
                "ProviderAttributeValue": "subject-1",
            },
        }
    ]


def test_subject_may_contain_underscores(monkeypatch):
    _configure(monkeypatch)
    client = FakeCognito([_user("ada")])
    pre_sign_up.handler(event := _event(user_name="Google_abc_def+gh=="), None, client=client)
    assert event is not None
    assert client.link_calls[0]["SourceUser"]["ProviderAttributeValue"] == "abc_def+gh=="
    assert client.link_calls[0]["SourceUser"]["ProviderName"] == "Google"


def test_provider_prefix_match_is_case_sensitive(monkeypatch):
    _configure(monkeypatch)
    client = FakeCognito([_user("ada")])
    pre_sign_up.handler(_event(user_name="okta_subject-1"), None, client=client)
    assert client.link_calls == []


def test_unverified_oidc_email_does_not_link(monkeypatch):
    _configure(monkeypatch)
    client = FakeCognito([_user("ada")])
    pre_sign_up.handler(_event(verified="false"), None, client=client)
    pre_sign_up.handler(_event(verified=None), None, client=client)
    assert client.link_calls == []


def test_saml_provider_can_link_without_email_verified(monkeypatch):
    _configure(monkeypatch)
    client = FakeCognito([_user("ada")])
    pre_sign_up.handler(
        _event(user_name="EntraID_object-id", verified=None),
        None,
        client=client,
    )
    assert client.link_calls[0]["SourceUser"]["ProviderName"] == "EntraID"
    assert client.link_calls[0]["SourceUser"]["ProviderAttributeValue"] == "object-id"


def test_explicit_false_email_verified_is_not_trusted_for_saml(monkeypatch):
    _configure(monkeypatch)
    client = FakeCognito([_user("ada")])
    pre_sign_up.handler(
        _event(user_name="EntraID_object-id", verified="false"),
        None,
        client=client,
    )
    assert client.link_calls == []


def test_deny_unverified_blocks_sign_up(monkeypatch):
    _configure(monkeypatch)
    monkeypatch.setenv("DENY_UNVERIFIED_EMAIL", "true")
    client = FakeCognito([_user("ada")])
    try:
        pre_sign_up.handler(_event(verified="false"), None, client=client)
    except Exception as exc:
        assert str(exc) == pre_sign_up.GENERIC_FAILURE
    else:
        raise AssertionError("expected sign-up to be denied")
    assert client.filters == []


def test_ambiguous_native_users_are_rejected(monkeypatch):
    _configure(monkeypatch)
    client = FakeCognito([_user("ada"), _user("ada-duplicate")])
    try:
        pre_sign_up.handler(_event(), None, client=client)
    except Exception as exc:
        assert str(exc) == pre_sign_up.GENERIC_FAILURE
        assert "ada@example.com" not in str(exc)
    else:
        raise AssertionError("expected an ambiguous link to fail")
    assert client.link_calls == []


def test_external_and_unverified_native_profiles_are_not_targets(monkeypatch):
    _configure(monkeypatch)
    client = FakeCognito(
        [
            _user("federated", status="EXTERNAL_PROVIDER"),
            _user("pending", email_verified="false"),
            _user("reset", status="FORCE_CHANGE_PASSWORD"),
        ]
    )
    pre_sign_up.handler(_event(), None, client=client)
    assert client.link_calls == []


def test_unknown_provider_does_not_link(monkeypatch):
    _configure(monkeypatch)
    client = FakeCognito([_user("ada")])
    pre_sign_up.handler(_event(user_name="Other_subject"), None, client=client)
    assert client.link_calls == []


def test_already_linked_error_continues(monkeypatch):
    _configure(monkeypatch)
    client = FakeCognito([_user("ada")], link_error=CodedError("AliasExistsException"))
    assert pre_sign_up.handler(_event(), None, client=client)["userName"] == "Okta_subject-1"


def test_unexpected_link_error_is_generic(monkeypatch):
    _configure(monkeypatch)
    client = FakeCognito([_user("ada")], link_error=CodedError("InvalidParameterException"))
    try:
        pre_sign_up.handler(_event(), None, client=client)
    except Exception as exc:
        assert str(exc) == pre_sign_up.GENERIC_FAILURE
    else:
        raise AssertionError("expected the link failure to be generic")


def test_unsafe_email_never_reaches_list_users(monkeypatch):
    _configure(monkeypatch)
    client = FakeCognito([_user("ada")])
    try:
        pre_sign_up.handler(_event(email='ada"@example.com'), None, client=client)
    except Exception as exc:
        assert str(exc) == pre_sign_up.GENERIC_FAILURE
    else:
        raise AssertionError("expected a rejected email")
    assert client.filters == []


def test_list_users_follows_pagination(monkeypatch):
    _configure(monkeypatch)
    client = FakeCognito(
        [],
        pages=[
            {"Users": [_user("ignore", status="UNCONFIRMED")], "PaginationToken": "1"},
            {"Users": [_user("ada")]},
        ],
    )
    pre_sign_up.handler(_event(), None, client=client)
    assert client.link_calls[0]["DestinationUser"]["ProviderAttributeValue"] == "ada"
    assert client.filters == ['email = "ada@example.com"', 'email = "ada@example.com"']


def test_parse_federated_username_uses_the_longest_provider():
    parsed = pre_sign_up.parse_federated_username("OktaSAML_abc_def", ["Okta", "OktaSAML"])
    assert parsed == ("OktaSAML", "abc_def")
    assert pre_sign_up.parse_federated_username("Okta_", ["Okta"]) is None
