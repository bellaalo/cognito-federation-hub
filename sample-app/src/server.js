import express from "express";
import { pathToFileURL } from "node:url";

import {
  buildAuthorizeUrl,
  buildLogoutUrl,
  createPkce,
  exchangeCode,
  randomUrlToken,
  revokeRequest,
} from "./oauth.js";
import { publicClaims, renderPage } from "./page.js";
import { createSessionStore } from "./sessions.js";
import { cognitoJwks, verifyCognitoToken } from "./tokens.js";

const TXN_COOKIE = "fh_txn";
const SESSION_COOKIE = "fh_session";
const TXN_MAX_AGE_MS = 10 * 60 * 1000;

export function configFromEnv(env = process.env) {
  const required = [
    "COGNITO_DOMAIN",
    "AWS_REGION",
    "USER_POOL_ID",
    "CLIENT_ID",
    "REDIRECT_URI",
    "LOGOUT_URI",
  ];
  const missing = required.filter((key) => !env[key]);
  if (missing.length > 0) {
    throw new Error(`Missing environment variables: ${missing.join(", ")}`);
  }
  const config = {
    domain: env.COGNITO_DOMAIN,
    region: env.AWS_REGION,
    userPoolId: env.USER_POOL_ID,
    clientId: env.CLIENT_ID,
    redirectUri: env.REDIRECT_URI,
    logoutUri: env.LOGOUT_URI,
    idpIdentifiers: splitList(env.IDP_IDENTIFIERS),
    identityProviders: splitList(env.IDENTITY_PROVIDERS),
    scopes: splitList(env.SCOPES || "openid email profile"),
    cookieSecure: env.COOKIE_SECURE === "true",
    port: Number(env.PORT || 3000),
  };
  assertRedirect(config.redirectUri, "REDIRECT_URI");
  assertRedirect(config.logoutUri, "LOGOUT_URI");
  if (config.domain.includes("://") || config.domain.includes("/")) {
    throw new Error("COGNITO_DOMAIN must be a hostname");
  }
  return config;
}

export function createApp(config, dependencies = {}) {
  const fetchImpl = dependencies.fetch ?? globalThis.fetch;
  const jwks = dependencies.jwks ?? cognitoJwks(config.region, config.userPoolId);
  const sessions = dependencies.sessions ?? createSessionStore();
  const app = express();
  app.disable("x-powered-by");
  app.use(express.urlencoded({ extended: false }));
  app.use((req, res, next) => {
    res.set("Cache-Control", "no-store");
    res.set("Referrer-Policy", "no-referrer");
    res.set("X-Content-Type-Options", "nosniff");
    res.set("X-Frame-Options", "DENY");
    res.set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'");
    req.cookies = parseCookies(req.headers.cookie);
    next();
  });

  app.get("/healthz", (_req, res) => {
    res.json({ status: "ok" });
  });

  app.get("/", (req, res) => {
    const session = currentSession(sessions, req.cookies[SESSION_COOKIE]);
    res.type("html").send(
      renderPage({
        idpIdentifiers: config.idpIdentifiers,
        identityProviders: config.identityProviders,
        session: session ? presentSession(session) : null,
      }),
    );
  });

  app.get("/login", (req, res) => {
    const idpIdentifier = single(req.query.idp_identifier);
    const identityProvider = single(req.query.identity_provider);
    if (idpIdentifier && identityProvider) {
      return sendError(res, 400, "Choose one identity provider.");
    }
    if (idpIdentifier && !config.idpIdentifiers.includes(idpIdentifier)) {
      return sendError(res, 400, "That identity provider is not configured.");
    }
    if (identityProvider && !config.identityProviders.includes(identityProvider)) {
      return sendError(res, 400, "That identity provider is not configured.");
    }
    const { verifier, challenge } = createPkce();
    const state = randomUrlToken();
    const nonce = randomUrlToken();
    const url = buildAuthorizeUrl({
      domain: config.domain,
      clientId: config.clientId,
      redirectUri: config.redirectUri,
      scopes: config.scopes,
      state,
      nonce,
      codeChallenge: challenge,
      idpIdentifier,
      identityProvider,
    });
    res.cookie(TXN_COOKIE, encodeCookie({ state, nonce, verifier }), cookieOptions(config, TXN_MAX_AGE_MS));
    return res.redirect(url);
  });

  app.get(
    "/callback",
    asyncHandler(async (req, res) => {
      if (req.query.error) {
        clearTxn(res, config);
        return sendError(res, 400, "The identity provider rejected the sign-in.");
      }
      const code = single(req.query.code);
      const state = single(req.query.state);
      const txn = decodeCookie(req.cookies[TXN_COOKIE]);
      clearTxn(res, config);
      if (!txn || !code || !state || state !== txn.state || code.length > 2048) {
        return sendError(res, 400, "The sign-in response could not be verified.");
      }
      let tokens;
      try {
        tokens = await exchangeCode({
          domain: config.domain,
          clientId: config.clientId,
          redirectUri: config.redirectUri,
          code,
          codeVerifier: txn.verifier,
          fetchImpl,
        });
      } catch {
        return sendError(res, 401, "The token request was rejected.");
      }
      let idTokenClaims;
      let accessTokenClaims;
      try {
        idTokenClaims = await verifyCognitoToken(tokens.id_token, {
          region: config.region,
          userPoolId: config.userPoolId,
          clientId: config.clientId,
          tokenUse: "id",
          nonce: txn.nonce,
          jwks,
        });
        accessTokenClaims = await verifyCognitoToken(tokens.access_token, {
          region: config.region,
          userPoolId: config.userPoolId,
          clientId: config.clientId,
          tokenUse: "access",
          jwks,
        });
      } catch {
        return sendError(res, 401, "The tokens could not be verified.");
      }
      const sessionId = sessions.save({
        idTokenClaims,
        accessTokenClaims,
        refreshToken: typeof tokens.refresh_token === "string" ? tokens.refresh_token : "",
      });
      res.cookie(SESSION_COOKIE, sessionId, cookieOptions(config, 60 * 60 * 1000));
      return res.redirect("/");
    }),
  );

  app.post(
    "/logout",
    asyncHandler(async (req, res) => {
      const session = sessions.delete(req.cookies[SESSION_COOKIE]);
      res.clearCookie(SESSION_COOKIE, cookieOptions(config));
      if (session?.refreshToken) {
        const request = revokeRequest({
          domain: config.domain,
          clientId: config.clientId,
          refreshToken: session.refreshToken,
        });
        try {
          await fetchImpl(request.url, request.init);
        } catch {
          // Local sign-out still proceeds. The refresh token remains until it expires.
        }
      }
      return res.redirect(
        buildLogoutUrl({
          domain: config.domain,
          clientId: config.clientId,
          logoutUri: config.logoutUri,
        }),
      );
    }),
  );

  app.use((error, _req, res, _next) => {
    console.error(`request failed: ${error.name || "Error"}`);
    if (res.headersSent) {
      return;
    }
    sendError(res, 500, "The request could not be completed.");
  });

  return app;
}

function currentSession(sessions, sessionId) {
  const session = sessions.read(sessionId);
  if (!session) {
    return null;
  }
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(session.idTokenClaims?.exp) || session.idTokenClaims.exp <= now) {
    sessions.delete(sessionId);
    return null;
  }
  return session;
}

function presentSession(session) {
  return {
    idTokenClaims: publicClaims(session.idTokenClaims),
    accessTokenClaims: publicClaims(session.accessTokenClaims),
  };
}

function sendError(res, status, message) {
  return res.status(status).type("html").send(renderPage({ error: message }));
}

function cookieOptions(config, maxAge) {
  return {
    httpOnly: true,
    sameSite: "lax",
    secure: config.cookieSecure,
    path: "/",
    ...(maxAge ? { maxAge } : {}),
  };
}

function clearTxn(res, config) {
  res.clearCookie(TXN_COOKIE, cookieOptions(config));
}

function encodeCookie(value) {
  return Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
}

function decodeCookie(value) {
  if (!value || value.length > 4096) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(value, "base64url").toString("utf8"));
    if (!parsed || typeof parsed.state !== "string" || typeof parsed.nonce !== "string" || typeof parsed.verifier !== "string") {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function parseCookies(header) {
  const cookies = {};
  if (!header) {
    return cookies;
  }
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index === -1) {
      continue;
    }
    const name = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (name) {
      cookies[name] = decodeURIComponent(value);
    }
  }
  return cookies;
}

function splitList(value) {
  if (!value) {
    return [];
  }
  return value
    .split(/[,\s]+/)
    .map((part) => part.trim())
    .filter(Boolean);
}

function single(value) {
  return typeof value === "string" ? value : "";
}

function assertRedirect(value, name) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${name} is not a URL`);
  }
  const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";
  if (url.protocol === "https:" || (url.protocol === "http:" && local)) {
    return;
  }
  throw new Error(`${name} must be https, or http on localhost`);
}

function asyncHandler(fn) {
  return (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

function isMain() {
  const entry = process.argv[1];
  return Boolean(entry) && import.meta.url === pathToFileURL(entry).href;
}

if (isMain()) {
  const config = configFromEnv();
  const app = createApp(config);
  app.listen(config.port, () => {
    console.log(`sample app listening on http://localhost:${config.port}`);
  });
}
