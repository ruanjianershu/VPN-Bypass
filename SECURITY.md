# Security Policy

## Reporting Security Issues

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please use GitHub's private vulnerability reporting:

1. Go to the **Security** tab of this repository
2. Click **"Report a vulnerability"**
3. Fill out the form with details

I will respond within **48 hours** and work with you to understand and address the issue.

### What to Include

- Type of issue (e.g., XSS, SQL injection, authentication bypass)
- Full paths of affected source files
- Step-by-step instructions to reproduce
- Proof-of-concept or exploit code (if possible)
- Impact assessment and potential attack scenarios

## Supported Versions

Only the latest version receives security updates. Please always use the most recent release.

## Security Best Practices for Contributors

1. **Never commit secrets** — use environment variables
2. **Validate all input** — especially from external sources
3. **Keep dependencies updated** — Dependabot is enabled on this repo
4. **Follow the principle of least privilege** in all code

## Managed OpenConnect Security Notes

Managed OpenConnect support is built around a strict separation between profile data and credentials:

- the app profile stores only non-secret connection metadata;
- the VPN password is saved in the user's macOS Keychain;
- the password is never supplied through command-line arguments or exported configuration;
- helper diagnostics and acceptance reports must redact credentials, cookies, tokens, and certificate pins.

The privileged helper installs only the bundled OpenConnect runtime whose manifest hash matches the helper-compiled digest. Runtime replacement fails closed while a live managed session, stopping session, or recoverable journal is present. The helper also validates runtime ownership, permissions, architecture slices, and dynamic-library dependencies before use.

Acceptance reports under `~/Library/Logs/VPNBypass/Acceptance/` are local diagnostic artifacts. Do not commit them or attach them publicly without manual review; even redacted reports can reveal environment-specific hostnames, interface names, or internal routing shape.

## Contact

For security questions that aren't vulnerabilities, open a regular issue or reach out via the repository's Discussions tab.
