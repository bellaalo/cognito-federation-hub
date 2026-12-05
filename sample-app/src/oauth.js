import { createHash, randomBytes } from "node:crypto";

const SCOPE_PATTERN = /^[\w./:-]+$/;

export function createPkce() {
  const verifier = randomBytes(32).toString("base64url");
  return { verifier, challenge: codeChallenge(verifier) };
}

export function codeChallenge(verifier) {
  return createHash("sha256").update(verifier).digest("base64url");
}

export function randomUrlToken() {
  return randomBytes(32).toString("base64url");
}

/**
 * Build Cognito's authorize URL.
 *
 * `idpIdentifier` skips managed login and redirects to a SAML or OIDC IdP.
 * `identityProvider` does the same for a provider name, including the social
 * provider name `Google`. Sending neither lands on managed login.
 * https://docs.aws.amazon.com/cognito/latest/developerguide/authorization-endpoint.html
 */
export function buildAuthorizeUrl({
  domain,
  clientId,
  redirectUri,
  scopes,
  state,
  nonce,
  codeChallenge: challenge,
  idpIdentifier,
  identityProvider,
}) {
  assertHostname(domain);
  if (idpIdentifier && identityProvider) {
    throw new Error("Set idp_identifier or identity_provider, not both.");
  }
  if (!Array.isArray(scopes) || scopes.length === 0 || scopes.some((scope) => !SCOPE_PATTERN.test(scope))) {
    throw new Error("scopes must be a non-empty list of scope tokens.");
  }
  const url = new URL(`https://${domain}/oauth2/authorize`);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", clientId);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("scope", scopes.join(" "));
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");
  if (idpIdentifier) {
    url.searchParams.set("idp_identifier", idpIdentifier);
  }
  if (identityProvider) {
    url.searchParams.set("identity_provider", identityProvider);
  }
  return url.toString();
}

export function buildLogoutUrl({ domain, clientId, logoutUri }) {
  assertHostname(domain);
  const url = new URL(`https://${domain}/logout`);
  url.searchParams.set("client_id", clientId);
  url.searchParams.set("logout_uri", logoutUri);
  return url.toString();
}

export function revokeRequest({ domain, clientId, refreshToken }) {
  assertHostname(domain);
  const body = new URLSearchParams({
    token: refreshToken,
    client_id: clientId,
  });
  return {
    url: `https://${domain}/oauth2/revoke`,
    init: {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body,
    },
  };
}

export async function exchangeCode({
  domain,
  clientId,
  redirectUri,
  code,
  codeVerifier,
  fetchImpl = globalThis.fetch,
}) {
  assertHostname(domain);
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: clientId,
    redirect_uri: redirectUri,
    code,
    code_verifier: codeVerifier,
  });
  if (body.has("client_secret")) {
    throw new Error("This public client must not send a client secret.");
  }
  const response = await fetchImpl(`https://${domain}/oauth2/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
  if (!response.ok) {
    const error = new Error("token endpoint rejected the authorization code");
    error.status = response.status;
    throw error;
  }
  return response.json();
}

function assertHostname(domain) {
  if (typeof domain !== "string" || domain.length === 0 || domain.includes("://") || domain.includes("/")) {
    throw new Error("Cognito domain must be a hostname.");
  }
}
