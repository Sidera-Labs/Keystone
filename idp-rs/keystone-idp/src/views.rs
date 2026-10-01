//! Login / error HTML views.
//!
//! Thin stub for #21 walkthrough; full parity with views.js lands in #22.

pub fn stub_login_page(uid: &str, error: Option<&str>) -> String {
    let err = error
        .map(|e| {
            format!(
                "<p role=\"alert\">{}</p>",
                e.replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
            )
        })
        .unwrap_or_default();
    format!(
        r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Keystone sign-in</title>
<meta http-equiv="Cache-Control" content="no-store"></head>
<body>
<h1>Sign in</h1>
{err}
<form method="post" action="/interaction/{uid}/login" autocomplete="on">
  <label>Username <input name="username" autocomplete="username" required></label>
  <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
  <button type="submit">Continue</button>
</form>
<!-- stub login; full UI parity in #22 -->
</body>
</html>"#
    )
}
