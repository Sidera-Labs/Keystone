function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function layout({ title, body }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)}</title>
  <style>
    :root { color-scheme: dark; }
    body {
      margin: 0;
      font-family: ui-sans-serif, system-ui, sans-serif;
      background: #0f1419;
      color: #e7ecf3;
    }
    main {
      max-width: 420px;
      margin: 12vh auto;
      padding: 32px;
      background: #171e27;
      border: 1px solid #2a3544;
      border-radius: 16px;
    }
    h1 { margin: 0 0 8px; font-size: 1.5rem; }
    p { color: #9aa8b7; }
    label { display: block; margin: 16px 0 6px; font-size: 0.9rem; }
    input {
      width: 100%;
      box-sizing: border-box;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid #334155;
      background: #0f1419;
      color: inherit;
    }
    button {
      margin-top: 20px;
      width: 100%;
      padding: 12px;
      border: 0;
      border-radius: 8px;
      background: #6ee7b7;
      color: #042f1e;
      font-weight: 700;
      cursor: pointer;
    }
    .error {
      background: #3f1d24;
      color: #fecdd3;
      padding: 10px 12px;
      border-radius: 8px;
    }
    .muted { font-size: 0.85rem; }
  </style>
</head>
<body>
  <main>${body}</main>
</body>
</html>`;
}

export function loginPage({ uid, error, csrfToken = '' }) {
  const errorHtml = error ? `<p class="error">${escapeHtml(error)}</p>` : '';
  return layout({
    title: 'Sign in to Keystone',
    body: `
      <h1>Keystone</h1>
      <p>Sign in with a local user to continue.</p>
      ${errorHtml}
      <form method="post" action="/interaction/${encodeURIComponent(uid)}/login">
        <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}">
        <label for="username">Username</label>
        <input id="username" name="username" autocomplete="username" required autofocus>
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required>
        <button type="submit">Sign in</button>
      </form>
      <p class="muted">Set KEYSTONE_DEMO_PASSWORD in .env. Placeholder passwords such as changeme are refused. SAML is not in v1.</p>
    `,
  });
}

export function errorPage(message) {
  return layout({
    title: 'Keystone error',
    body: `<h1>Something went wrong</h1><p class="error">${escapeHtml(message)}</p>`,
  });
}
