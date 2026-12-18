import assert from "node:assert/strict";
import test from "node:test";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from "jose";

import { issuerFor, jwksUrl, verifyCognitoToken } from "../src/tokens.js";

const region = "us-east-1";
const userPoolId = "us-east-1_EXAMPLE";
const clientId = "client-id";
const issuer = issuerFor(region, userPoolId);

async function fixture() {
  const { publicKey, privateKey } = await generateKeyPair("RS256", { extractable: true });
  const jwk = await exportJWK(publicKey);
  jwk.kid = "test-key";
  jwk.alg = "RS256";
  jwk.use = "sig";
  return {
    privateKey,
    jwks: createLocalJWKSet({ keys: [jwk] }),
  };
}

function sign(privateKey, claims, { audience, subject = "user-sub" } = {}) {
  let builder = new SignJWT(claims)
    .setProtectedHeader({ alg: "RS256", kid: "test-key" })
    .setIssuer(issuer)
    .setSubject(subject)
    .setIssuedAt()
    .setExpirationTime("10m");
  if (audience) {
    builder = builder.setAudience(audience);
  }
  return builder.sign(privateKey);
}

test("issuer and JWKS use the regional cognito-idp host", () => {
  assert.equal(issuer, "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE");
  assert.equal(
    jwksUrl(region, userPoolId).href,
    "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE/.well-known/jwks.json",
  );
  assert.equal(issuer.includes("amazoncognito.com"), false);
});

test("accepts a matching ID token and access token", async () => {
  const { privateKey, jwks } = await fixture();
  const idToken = await sign(
    privateKey,
    { token_use: "id", nonce: "nonce-1", email: "ada@example.com", "cognito:groups": ["engineers"], roles: ["engineer"] },
    { audience: clientId },
  );
  const accessToken = await sign(privateKey, {
    token_use: "access",
    client_id: clientId,
    scope: "openid email profile",
  });
  const idClaims = await verifyCognitoToken(idToken, {
    region,
    userPoolId,
    clientId,
    tokenUse: "id",
    nonce: "nonce-1",
    jwks,
  });
  const accessClaims = await verifyCognitoToken(accessToken, {
    region,
    userPoolId,
    clientId,
    tokenUse: "access",
    jwks,
  });
  assert.equal(idClaims.email, "ada@example.com");
  assert.deepEqual(idClaims.roles, ["engineer"]);
  assert.equal(accessClaims.client_id, clientId);
});

test("rejects the wrong audience, issuer, nonce, token use, client, expiry, and algorithm", async () => {
  const { privateKey, jwks } = await fixture();
  const otherKey = await generateKeyPair("RS256");
  const good = await sign(privateKey, { token_use: "id", nonce: "nonce-1" }, { audience: clientId });
  const shared = { region, userPoolId, clientId, tokenUse: "id", nonce: "nonce-1", jwks };

  const wrongAudience = await sign(privateKey, { token_use: "id", nonce: "nonce-1" }, { audience: "other-client" });
  const wrongNonce = await sign(privateKey, { token_use: "id", nonce: "other" }, { audience: clientId });
  const accessAsId = await sign(privateKey, { token_use: "access", client_id: clientId });
  const wrongClient = await sign(privateKey, { token_use: "access", client_id: "other-client" });
  const expired = await new SignJWT({ token_use: "id", nonce: "nonce-1" })
    .setProtectedHeader({ alg: "RS256", kid: "test-key" })
    .setIssuer(issuer)
    .setAudience(clientId)
    .setSubject("user-sub")
    .setIssuedAt(Math.floor(Date.now() / 1000) - 120)
    .setExpirationTime(Math.floor(Date.now() / 1000) - 60)
    .sign(privateKey);
  const wrongIssuer = await new SignJWT({ token_use: "id", nonce: "nonce-1" })
    .setProtectedHeader({ alg: "RS256", kid: "test-key" })
    .setIssuer("https://demo.auth.us-east-1.amazoncognito.com")
    .setAudience(clientId)
    .setSubject("user-sub")
    .setExpirationTime("10m")
    .sign(privateKey);
  const otherSignature = await new SignJWT({ token_use: "id", nonce: "nonce-1" })
    .setProtectedHeader({ alg: "RS256", kid: "test-key" })
    .setIssuer(issuer)
    .setAudience(clientId)
    .setSubject("user-sub")
    .setExpirationTime("10m")
    .sign(otherKey.privateKey);
  const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ sub: "user-sub", token_use: "id" })).toString("base64url");
  const unsigned = `${header}.${payload}.`;

  await assert.rejects(verifyCognitoToken(wrongAudience, shared));
  await assert.rejects(verifyCognitoToken(wrongNonce, shared));
  await assert.rejects(verifyCognitoToken(accessAsId, shared));
  await assert.rejects(
    verifyCognitoToken(wrongClient, { ...shared, tokenUse: "access", nonce: undefined }),
  );
  await assert.rejects(verifyCognitoToken(expired, shared));
  await assert.rejects(verifyCognitoToken(wrongIssuer, shared));
  await assert.rejects(verifyCognitoToken(otherSignature, shared));
  await assert.rejects(verifyCognitoToken(unsigned, shared));
  await assert.rejects(verifyCognitoToken(good, { ...shared, userPoolId: "us-east-1_OTHER" }));
});
