export function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function renderPage({
  error = "",
  idpIdentifiers = [],
  identityProviders = [],
  session = null,
}) {
  const signedIn = session
    ? `<section class="panel">
        <h2>Verified claims</h2>
        <p class="note">These values were read from JWTs checked in this process. The raw tokens are not in the page or the cookie.</p>
        ${renderClaims("ID token", session.idTokenClaims)}
        ${renderClaims("Access token", session.accessTokenClaims)}
        <form method="post" action="/logout">
          <button type="submit">Sign out</button>
        </form>
      </section>`
    : `<section class="panel">
        <h2>Sign in</h2>
        <p>An identifier skips the chooser and goes to that SAML or OIDC provider. Google uses the provider name. With no hint, Cognito shows managed login.</p>
        <ul class="actions">
          ${idpIdentifiers
            .map(
              (identifier) =>
                `<li><a href="/login?idp_identifier=${encodeURIComponent(identifier)}">Continue with ${escapeHtml(identifier)}</a></li>`,
            )
            .join("")}
          ${identityProviders
            .map(
              (provider) =>
                `<li><a href="/login?identity_provider=${encodeURIComponent(provider)}">Continue with ${escapeHtml(provider)}</a></li>`,
            )
            .join("")}
          <li><a href="/login">Managed login</a></li>
        </ul>
      </section>`;

  const errorBlock = error ? `<p class="error" role="alert">${escapeHtml(error)}</p>` : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <title>Cognito federation hub</title>
  <style>
    :root {
      color-scheme: light;
      --bg: #f3f0e8;
      --ink: #1d1a16;
      --muted: #5e584e;
      --line: #d8d0c3;
      --card: #fffdf8;
      --accent: #1f4b3a;
      --accent-ink: #f7f4ee;
      --danger: #7a2e24;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Georgia, "Iowan Old Style", "Palatino Linotype", serif;
      background: var(--bg);
      color: var(--ink);
      line-height: 1.5;
    }
    main { max-width: 44rem; margin: 0 auto; padding: 2.5rem 1.25rem 4rem; }
    header p { color: var(--muted); }
    .banner {
      display: inline-block;
      margin: 0 0 0.75rem;
      padding: 0.15rem 0.5rem;
      border: 1px solid var(--line);
      letter-spacing: 0.04em;
      text-transform: uppercase;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.75rem;
    }
    h1 { font-size: 2rem; line-height: 1.15; margin: 0 0 0.5rem; }
    h2 { font-size: 1.25rem; margin: 0 0 0.5rem; }
    .panel {
      background: var(--card);
      border: 1px solid var(--line);
      padding: 1.25rem;
      margin-top: 1.5rem;
    }
    .actions { list-style: none; padding: 0; margin: 1rem 0 0; }
    .actions a, button {
      display: inline-block;
      margin: 0.25rem 0;
      padding: 0.45rem 0.75rem;
      background: var(--accent);
      color: var(--accent-ink);
      text-decoration: none;
      border: 0;
      font: inherit;
      cursor: pointer;
    }
    .note, .meta { color: var(--muted); }
    .error { color: var(--danger); }
    table { width: 100%; border-collapse: collapse; margin: 0.5rem 0 1rem; }
    th, td {
      text-align: left;
      vertical-align: top;
      border-top: 1px solid var(--line);
      padding: 0.4rem 0.5rem 0.4rem 0;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.85rem;
    }
    th { width: 38%; font-weight: 600; }
  </style>
</head>
<body>
  <main>
    <header>
      <p class="banner">Reference demo</p>
      <h1>Cognito federation hub</h1>
      <p>This sample signs in through Amazon Cognito and checks the tokens it issues. It does not talk to Okta, Entra ID, or Google directly, and it does not hold their secrets.</p>
    </header>
    ${errorBlock}
    ${signedIn}
  </main>
</body>
</html>`;
}

function renderClaims(title, claims) {
  const rows = Object.entries(claims ?? {})
    .map(([key, value]) => {
      const rendered = typeof value === "string" ? value : JSON.stringify(value);
      return `<tr><th>${escapeHtml(key)}</th><td>${escapeHtml(rendered)}</td></tr>`;
    })
    .join("");
  return `<h3>${escapeHtml(title)}</h3><table>${rows}</table>`;
}

export function publicClaims(claims) {
  if (!claims || typeof claims !== "object") {
    return {};
  }
  const hidden = new Set(["at_hash", "origin_jti", "jti", "event_id"]);
  return Object.fromEntries(Object.entries(claims).filter(([key]) => !hidden.has(key)));
}
