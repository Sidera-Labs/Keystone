# Security Policy

## Reporting a vulnerability

Please report vulnerabilities **privately** using [GitHub's private
vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing/privately-reporting-a-security-vulnerability)
on this repository. On the repository page: **Security → Report a
vulnerability**.

Do not open a public issue, pull request, or discussion for a security
report. This project does not publish a personal email address for
vulnerability reports.

We will acknowledge reports and work on a fix on a timeline that matches
the severity. There is no formal SLA.

Maintainers: private vulnerability reporting is enabled on this repository,
so the **Report a vulnerability** form is available.

## Supported versions

The supported code is the `main` branch of this repository. There are no
numbered releases with a longer support window.

## What to know before production use

Keystone has **no independent security audit** and **no OpenID Certified /
OIDC conformance certification**.

v1 is a single-instance, local-user OpenID Connect provider. The README's
[Security posture](README.md#security-posture) section lists what is and
is not defended against, including a login throttle that persists in the
local `keystone.db` but is not shared across hosts, the lack
of MFA in v1, and TLS being the operator's responsibility at a reverse
proxy.
