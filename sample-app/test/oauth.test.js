import assert from "node:assert/strict";
import test from "node:test";

import {
  buildAuthorizeUrl,
  buildLogoutUrl,
  codeChallenge,
  createPkce,
  exchangeCode,
  revokeRequest,
} from "../src/oauth.js";

const base = {
  domain: "demo.auth.us-east-1.amazoncognito.com",
  clientId: "client-id",
  redirectUri: "http://localhost:3000/callback",
  scopes: ["openid", "email", "profile"],
  state: "state-value",
  nonce: "nonce-value",
  codeChallenge: "challenge-value",
};

test("code challenge is the base64url SHA-256 of the verifier", () => {
  const { verifier, challenge } = createPkce();
  assert.equal(challenge, codeChallenge(verifier));
  assert.ok(verifier.length >= 43 && verifier.length <= 128);
  assert.equal(challenge.includes("="), false);
  assert.equal(challenge.includes("+"), false);
});

test("authorize URL hints a SAML or OIDC provider with idp_identifier", () => {
  const url = new URL(buildAuthorizeUrl({ ...base, idpIdentifier: "okta" }));
  assert.equal(url.origin, "https://demo.auth.us-east-1.amazoncognito.com");
  assert.equal(url.pathname, "/oauth2/authorize");
  assert.equal(url.searchParams.get("response_type"), "code");
  assert.equal(url.searchParams.get("idp_identifier"), "okta");
  assert.equal(url.searchParams.get("identity_provider"), null);
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
  assert.equal(url.searchParams.get("code_challenge"), "challenge-value");
  assert.equal(url.searchParams.get("scope"), "openid email profile");
  assert.equal(url.searchParams.has("client_secret"), false);
});

test("Google is selected by identity_provider and managed login gets no hint", () => {
  const google = new URL(buildAuthorizeUrl({ ...base, identityProvider: "Google" }));
  assert.equal(google.searchParams.get("identity_provider"), "Google");
  assert.equal(google.searchParams.get("idp_identifier"), null);

  const managed = new URL(buildAuthorizeUrl(base));
  assert.equal(managed.searchParams.get("identity_provider"), null);
  assert.equal(managed.searchParams.get("idp_identifier"), null);
});

test("authorize URL rejects both hints and a non-hostname domain", () => {
  assert.throws(() => buildAuthorizeUrl({ ...base, idpIdentifier: "okta", identityProvider: "Google" }));
  assert.throws(() => buildAuthorizeUrl({ ...base, domain: "https://demo.auth.us-east-1.amazoncognito.com" }));
});

test("logout URL uses logout_uri and the revoke request has no client secret", () => {
  const logout = new URL(
    buildLogoutUrl({
      domain: base.domain,
      clientId: base.clientId,
      logoutUri: "http://localhost:3000/",
    }),
  );
  assert.equal(logout.pathname, "/logout");
  assert.equal(logout.searchParams.get("logout_uri"), "http://localhost:3000/");
  assert.equal(logout.searchParams.get("client_id"), "client-id");

  const revoke = revokeRequest({
    domain: base.domain,
    clientId: base.clientId,
    refreshToken: "refresh-token",
  });
  assert.equal(revoke.url, "https://demo.auth.us-east-1.amazoncognito.com/oauth2/revoke");
  assert.equal(revoke.init.body.get("token"), "refresh-token");
  assert.equal(revoke.init.body.has("client_secret"), false);
});

test("authorization code exchange posts the verifier and not a client secret", async () => {
  let seen;
  const fetchImpl = async (url, init) => {
    seen = { url, body: init.body };
    return { ok: true, status: 200, json: async () => ({ id_token: "id", access_token: "access" }) };
  };
  const tokens = await exchangeCode({
    domain: base.domain,
    clientId: base.clientId,
    redirectUri: base.redirectUri,
    code: "auth-code",
    codeVerifier: "verifier",
    fetchImpl,
  });
  assert.equal(tokens.access_token, "access");
  assert.equal(seen.url, "https://demo.auth.us-east-1.amazoncognito.com/oauth2/token");
  assert.equal(seen.body.get("grant_type"), "authorization_code");
  assert.equal(seen.body.get("code_verifier"), "verifier");
  assert.equal(seen.body.has("client_secret"), false);
});
