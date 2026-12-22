//! Login / error HTML views (parity with JS `views.js`).
//!
//! Markup and CSS are a mechanical port. The one addition is `role="alert"` on
//! the error message so screen readers announce it (WCAG 2.2 SC 4.1.3); it has
//! no visual effect.

pub fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Percent-encode everything but RFC 3986 unreserved characters. Stricter than
/// JS `encodeURIComponent`, which is fine for uids, codes and `state`.
pub fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

const STYLE: &str = r#"    :root { color-scheme: dark; }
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
      border: 1px solid #64748b;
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
    button.secondary {
      margin-top: 12px;
      background: transparent;
      color: #e7ecf3;
      border: 1px solid #64748b;
    }
    :focus-visible {
      outline: 2px solid #6ee7b7;
      outline-offset: 2px;
    }"#;

fn layout(title: &str, body: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <style>
{STYLE}
  </style>
</head>
<body>
  <main>{body}</main>
</body>
</html>"#,
        title = escape_html(title),
    )
}

fn error_html(message: &str) -> String {
    format!(
        r#"<p id="error" class="error" role="alert">{}</p>"#,
        escape_html(message)
    )
}

pub fn login_page(uid: &str, csrf_token: &str, error: Option<&str>) -> String {
    let error_html = error.map(error_html).unwrap_or_default();
    let body = format!(
        r#"
      <h1>Keystone</h1>
      <p>Sign in with a local user to continue.</p>
      {error_html}
      <form method="post" action="/interaction/{uid}/login">
        <input type="hidden" name="csrf_token" value="{csrf}">
        <label for="username">Username</label>
        <input id="username" name="username" autocomplete="username" required autofocus>
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required>
        <button type="submit">Sign in</button>
      </form>
    "#,
        uid = percent_encode(uid),
        csrf = escape_html(csrf_token),
    );
    layout("Sign in to Keystone", &body)
}

pub fn error_page(message: &str) -> String {
    layout(
        "Keystone error",
        &format!("<h1>Something went wrong</h1>{}", error_html(message)),
    )
}

/// RP-initiated logout confirmation (oidc-provider `logoutSource`). The form
/// carries the anti-forgery secret; "Yes" posts `logout=yes`, "No" ends only
/// this client's sign-in and keeps the IdP session.
pub fn logout_confirm_page(xsrf: &str, host: &str) -> String {
    let body = format!(
        r#"
      <h1>Sign out?</h1>
      <p>Do you want to sign out of Keystone at {host}?</p>
      <form method="post" action="/session/end/confirm">
        <input type="hidden" name="xsrf" value="{xsrf}">
        <button type="submit" name="logout" value="yes" autofocus>Yes, sign me out</button>
        <button type="submit" class="secondary">No, stay signed in</button>
      </form>
    "#,
        host = escape_html(host),
        xsrf = escape_html(xsrf),
    );
    layout("Sign out of Keystone", &body)
}

/// First-run "create the first admin" form (#6/#7). `return_to` is an
/// already-validated local path the operator came from (a login in progress).
pub fn setup_page(csrf_token: &str, return_to: Option<&str>, error: Option<&str>) -> String {
    let error_html = error.map(error_html).unwrap_or_default();
    // Only the over-72-byte error marks the password field invalid and points
    // it at the error box as well as the hint (#103).
    let password_aria = if error == Some(crate::security::PASSWORD_TOO_LONG) {
        r#"aria-invalid="true" aria-describedby="password_help error""#
    } else {
        r#"aria-describedby="password_help""#
    };
    let return_field = return_to
        .map(|r| {
            format!(
                r#"<input type="hidden" name="return_to" value="{}">"#,
                escape_html(r)
            )
        })
        .unwrap_or_default();
    let body = format!(
        r#"
      <h1>Set up Keystone</h1>
      <p>Keystone has no users yet. Create the first admin account.</p>
      {error_html}
      <form method="post" action="/setup">
        <input type="hidden" name="csrf_token" value="{csrf}">
        {return_field}
        <label for="setup_code">Setup code</label>
        <input id="setup_code" name="setup_code" autocomplete="one-time-code" spellcheck="false" required autofocus aria-describedby="setup_code_help">
        <p id="setup_code_help" class="muted">Printed in the IdP's log when it started, for example by <code>docker compose logs idp</code>.</p>
        <label for="username">Username</label>
        <input id="username" name="username" autocomplete="username" required>
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="new-password" minlength="12" required {password_aria}>
        <p id="password_help" class="muted">12 to 72 characters (fewer if it has accents or emoji).</p>
        <label for="confirm">Confirm password</label>
        <input id="confirm" name="confirm" type="password" autocomplete="new-password" minlength="12" required>
        <button type="submit">Create admin</button>
      </form>
    "#,
        csrf = escape_html(csrf_token),
    );
    layout("Set up Keystone", &body)
}

/// 403 for `/setup` from another machine (#84): the refusal as the heading,
/// then Prism's next step (SSH tunnel to loopback, or `keystone-idp user
/// add`). Plain text in `<code>`, no link back to /setup.
pub fn setup_not_local_page(heading: &str) -> String {
    let tunnel = escape_html("ssh -L 8080:127.0.0.1:<port> <host>");
    layout(
        "Keystone setup",
        &format!(
            "<h1>{heading}</h1>\n      <p>To finish setup from another machine, open an SSH tunnel to \
this host's loopback port (for example <code>{tunnel}</code>) and visit \
<code>http://127.0.0.1:8080/setup</code>, or create the first admin on the host with \
<code>keystone-idp user add</code>.</p>",
            heading = escape_html(heading),
        ),
    )
}

/// Shown after setup when there is no sign-in to return to.
pub fn setup_done_page(username: &str) -> String {
    layout(
        "Keystone is ready",
        &format!(
            "<h1>Keystone is ready</h1><p>Created the admin account <strong>{}</strong>. \
Go back to your app and sign in.</p>",
            escape_html(username)
        ),
    )
}

/// Post-logout landing page when the client gave no redirect
/// (oidc-provider `postLogoutSuccessSource`).
pub fn logout_success_page(client_name: Option<&str>) -> String {
    let with = client_name
        .map(|n| format!(" with {}", escape_html(n)))
        .unwrap_or_default();
    layout(
        "Signed out",
        &format!("<h1>Signed out</h1><p>Your sign-out{with} was successful.</p>"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // Mirrors idp/src/ux-paths.test.js view checks.
    #[test]
    fn login_page_has_error_and_csrf_but_no_password_value() {
        let html = login_page("abc", "tok123", Some("Invalid username or password"));
        assert!(html.contains(r#"class="error""#));
        assert!(html.contains(r#"role="alert""#));
        assert!(html.contains("Invalid username or password"));
        assert!(html.contains(r#"name="password""#));
        assert!(html.contains(r#"name="csrf_token" value="tok123""#));
        assert!(!html.to_lowercase().contains(r#"value="changeme""#));
        // #7: the page stands on its own; no pointers to env vars or docs.
        assert!(!html.contains("KEYSTONE_DEMO_PASSWORD"));
        assert!(!html.to_lowercase().contains("readme"));
        assert!(!html.contains("local-demo-secret"));
        assert!(!html.contains(r#"action="/logout""#));
    }

    #[test]
    fn no_error_block_without_error() {
        assert!(!login_page("abc", "t", None).contains(r#"class="error""#));
    }

    #[test]
    fn uid_path_traversal_is_encoded_in_form_action() {
        let html = login_page("../etc/passwd", "", None);
        assert!(html.contains(r#"action="/interaction/..%2Fetc%2Fpasswd/login""#));
        assert!(!html.contains(r#"action="/interaction/../etc/passwd"#));
    }

    #[test]
    fn csrf_value_is_attribute_escaped() {
        let html = login_page("abc", r#""><script>"#, None);
        assert!(!html.contains("<script>"));
        assert!(html.contains("&quot;&gt;&lt;script&gt;"));
    }

    #[test]
    fn error_page_escapes_html() {
        let html = error_page("<script>alert(1)</script>");
        assert!(html.contains(r#"class="error""#));
        assert!(!html.contains("<script>alert"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn logout_pages_escape_and_carry_xsrf() {
        let html = logout_confirm_page("s3cret", "<host>");
        assert!(html.contains(r#"name="xsrf" value="s3cret""#));
        assert!(html.contains(r#"action="/session/end/confirm""#));
        assert!(html.contains(r#"name="logout" value="yes""#));
        assert!(html.contains("&lt;host&gt;"));
        let html = logout_success_page(Some("Keystone Demo App"));
        assert!(html.contains("Your sign-out with Keystone Demo App was successful."));
        assert!(logout_success_page(None).contains("Your sign-out was successful."));
    }

    #[test]
    fn setup_not_local_page_gives_the_next_step() {
        let html = setup_not_local_page("Only here.");
        assert!(html.contains("<h1>Only here.</h1>"));
        assert!(html.contains(
            "<p>To finish setup from another machine, open an SSH tunnel to this host's loopback \
port (for example <code>ssh -L 8080:127.0.0.1:&lt;port&gt; &lt;host&gt;</code>) and visit \
<code>http://127.0.0.1:8080/setup</code>, or create the first admin on the host with \
<code>keystone-idp user add</code>.</p>"
        ));
        assert!(!html.contains("<port>") && !html.contains("<host>"));
        assert!(!html.contains("href="), "no link back to /setup");
    }

    #[test]
    fn setup_page_escapes_and_never_prefills_secrets() {
        let html = setup_page("t0k", Some(r#"/interaction/x"><b>"#), Some("<bad>"));
        assert!(html.contains(r#"name="csrf_token" value="t0k""#));
        assert!(html.contains("&lt;bad&gt;"));
        assert!(!html.contains("<b>"));
        assert!(html.contains(r#"autocomplete="new-password""#));
        for field in ["setup_code", "password", "confirm"] {
            assert!(
                !html.contains(&format!(r#"name="{field}" value="#)),
                "{field} prefilled"
            );
        }
        assert!(setup_done_page("<ann>").contains("&lt;ann&gt;"));
    }

    #[test]
    fn percent_encode_leaves_only_unreserved() {
        assert_eq!(percent_encode("a b"), "a%20b");
        assert_eq!(percent_encode("x&y=z"), "x%26y%3Dz");
        assert_eq!(percent_encode("ok-._~"), "ok-._~");
    }

    // #10: WCAG 2.2 AA 1.4.11 non-text contrast and 2.4.7/2.4.11/2.4.13 focus.
    #[test]
    fn style_meets_contrast_and_focus_spec() {
        assert_eq!(STYLE.matches("border: 1px solid #64748b;").count(), 2);
        assert!(!STYLE.contains("#334155"));
        assert!(STYLE.contains(":focus-visible {"));
        assert!(STYLE.contains("outline: 2px solid #6ee7b7;"));
        assert!(STYLE.contains("outline-offset: 2px;"));
        // Rendered pages carry the same stylesheet.
        let html = login_page("abc", "t", None);
        assert!(html.contains("border: 1px solid #64748b;"));
        assert!(html.contains("outline: 2px solid #6ee7b7;"));
    }
}
