import assert from "node:assert/strict";
import { once } from "node:events";
import test from "node:test";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from "jose";

import { createApp } from "../src/server.js";
import { issuerFor } from "../src/tokens.js";

const region = "us-east-1";
const userPoolId = "us-east-1_EXAMPLE";
const clientId = "client-id";
const issuer = issuerFor(region, userPoolId);

const config = {
  domain: "demo.auth.us-east-1.amazoncognito.com",
  region,
  userPoolId,
  clientId,
  redirectUri: "http://127.0.0.1:3000/callback",
  logoutUri: "http://127.0.0.1:3000/",
  idpIdentifiers: ["okta", "entra"],
  identityProviders: ["Google"],
  scopes: ["openid", "email", "profile"],
  cookieSecure: false,
  port: 0,
};

async function keys() {
  const { publicKey, privateKey } = await generateKeyPair("RS256", { extractable: true });
  const jwk = await exportJWK(publicKey);
  jwk.kid = "test-key";
  jwk.alg = "RS256";
  jwk.use = "sig";
  return { privateKey, jwks: createLocalJWKSet({ keys: [jwk] }) };
}

function sign(privateKey, claims, { audience } = {}) {
  let builder = new SignJWT(claims)
    .setProtectedHeader({ alg: "RS256", kid: "test-key" })
    .setIssuer(issuer)
    .setSubject("user-sub")
    .setIssuedAt()
    .setExpirationTime("10m");
  if (audience) {
    builder = builder.setAudience(audience);
  }
  return builder.sign(privateKey);
}

async function listen(app) {
  const server = app.listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address();
  return {
    server,
    base: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
      }),
  };
}

function cookieHeader(response) {
  const raw = response.headers.getSetCookie?.() ?? [];
  return raw.map((value) => value.split(";")[0]).join("; ");
}

test("home page offers idp_identifier hints and a managed login link", async () => {
  const { privateKey, jwks } = await keys();
  const app = createApp(config, { jwks, fetch: async () => ({ ok: false, status: 500 }) });
  const running = await listen(app);
  try {
    const response = await fetch(`${running.base}/`);
    const body = await response.text();
    assert.equal(response.status, 200);
    assert.match(body, /Reference demo/);
    assert.match(body, /\/login\?idp_identifier=okta/);
    assert.match(body, /\/login\?idp_identifier=entra/);
    assert.match(body, /\/login\?identity_provider=Google/);
    assert.match(body, /href="\/login"/);
    assert.equal(body.includes(privateKey ? "client_secret" : ""), false);
  } finally {
    await running.close();
  }
});

test("login redirects to the authorize endpoint and callback verifies tokens", async () => {
  const { privateKey, jwks } = await keys();
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), body: init?.body });
    const params = init?.body;
    const nonceCookie = calls.nonce;
    const idToken = await sign(
      privateKey,
      {
        token_use: "id",
        nonce: nonceCookie,
        email: "ada@example.com",
        "cognito:groups": ["engineers", "<script>"],
        roles: ["engineer"],
      },
      { audience: clientId },
    );
    const accessToken = await sign(privateKey, {
      token_use: "access",
      client_id: clientId,
      scope: "openid email profile",
      roles: ["engineer"],
    });
    assert.equal(params.get("client_secret"), null);
    return {
      ok: true,
      status: 200,
      json: async () => ({ id_token: idToken, access_token: accessToken, refresh_token: "refresh-token" }),
    };
  };
  const app = createApp(config, { jwks, fetch: fetchImpl });
  const running = await listen(app);
  try {
    const login = await fetch(`${running.base}/login?idp_identifier=entra`, { redirect: "manual" });
    assert.equal(login.status, 302);
    const location = new URL(login.headers.get("location"));
    assert.equal(location.pathname, "/oauth2/authorize");
    assert.equal(location.searchParams.get("idp_identifier"), "entra");
    assert.equal(location.searchParams.get("code_challenge_method"), "S256");
    const txn = cookieHeader(login);
    assert.match(txn, /fh_txn=/);
    assert.equal(txn.includes("ada@example.com"), false);

    const state = location.searchParams.get("state");
    const txnValue = txn.split("=")[1];
    const decoded = JSON.parse(Buffer.from(txnValue, "base64url").toString("utf8"));
    calls.nonce = decoded.nonce;

    const callback = await fetch(
      `${running.base}/callback?code=auth-code&state=${encodeURIComponent(state)}`,
      { redirect: "manual", headers: { cookie: txn } },
    );
    assert.equal(callback.status, 302);
    assert.equal(callback.headers.get("location"), "/");
    const session = cookieHeader(callback);
    assert.match(session, /fh_session=/);
    assert.equal(session.includes("refresh-token"), false);
    assert.equal(session.includes("ada@example.com"), false);

    const home = await fetch(`${running.base}/`, { headers: { cookie: session } });
    const body = await home.text();
    assert.match(body, /ada@example.com/);
    assert.match(body, /engineer/);
    assert.equal(body.includes("<script>"), false);
    assert.match(body, /&lt;script&gt;/);

    const logout = await fetch(`${running.base}/logout`, {
      method: "POST",
      redirect: "manual",
      headers: { cookie: session },
    });
    assert.equal(logout.status, 302);
    const signedOut = new URL(logout.headers.get("location"));
    assert.equal(signedOut.pathname, "/logout");
    assert.equal(signedOut.searchParams.get("logout_uri"), config.logoutUri);
    assert.equal(calls.at(-1).url.endsWith("/oauth2/revoke"), true);
    assert.equal(calls.at(-1).body.get("token"), "refresh-token");
  } finally {
    await running.close();
  }
});

test("rejects an unknown identifier, a mismatched state, and a reflected IdP error", async () => {
  const { jwks } = await keys();
  const app = createApp(config, { jwks, fetch: async () => ({ ok: false, status: 400 }) });
  const running = await listen(app);
  try {
    const unknown = await fetch(`${running.base}/login?idp_identifier=attacker.example`, { redirect: "manual" });
    assert.equal(unknown.status, 400);
    assert.equal(unknown.headers.get("location"), null);

    const login = await fetch(`${running.base}/login`, { redirect: "manual" });
    const badState = await fetch(`${running.base}/callback?code=auth-code&state=not-the-state`, {
      headers: { cookie: cookieHeader(login) },
    });
    assert.equal(badState.status, 400);

    const hostile = await fetch(
      `${running.base}/callback?error=access_denied&error_description=${encodeURIComponent("<script>alert(1)</script>")}`,
    );
    const body = await hostile.text();
    assert.equal(hostile.status, 400);
    assert.equal(body.includes("<script>"), false);
    assert.match(body, /rejected the sign-in/);
  } finally {
    await running.close();
  }
});
