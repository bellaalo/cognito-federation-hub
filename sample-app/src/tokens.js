import { createRemoteJWKSet, jwtVerify } from "jose";

export function issuerFor(region, userPoolId) {
  return `https://cognito-idp.${region}.amazonaws.com/${userPoolId}`;
}

export function jwksUrl(region, userPoolId) {
  return new URL(`${issuerFor(region, userPoolId)}/.well-known/jwks.json`);
}

export function cognitoJwks(region, userPoolId) {
  return createRemoteJWKSet(jwksUrl(region, userPoolId));
}

/**
 * Verify a Cognito user-pool JWT.
 *
 * Checks follow "Verifying a JSON web token":
 * https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-tokens-verifying-a-jwt.html
 *
 * The ID token audience is the app client id. The access token has no
 * audience of that form; its `client_id` claim must match instead. Signature
 * algorithm is restricted to RS256. Issuer is the regional cognito-idp host,
 * not the managed-login prefix domain.
 */
export async function verifyCognitoToken(token, options) {
  const { region, userPoolId, clientId, tokenUse, jwks, nonce } = options;
  if (tokenUse !== "id" && tokenUse !== "access") {
    throw new Error("token_use must be id or access");
  }
  const issuer = issuerFor(region, userPoolId);
  const { payload } = await jwtVerify(token, jwks, {
    issuer,
    audience: tokenUse === "id" ? clientId : undefined,
    algorithms: ["RS256"],
  });
  if (payload.token_use !== tokenUse) {
    throw new Error("token_use mismatch");
  }
  if (tokenUse === "access" && payload.client_id !== clientId) {
    throw new Error("client_id mismatch");
  }
  if (tokenUse === "id" && nonce !== undefined && payload.nonce !== nonce) {
    throw new Error("nonce mismatch");
  }
  return payload;
}
