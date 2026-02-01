## 2024-05-23 - CSP Hardening
**Vulnerability:** XSS risk via `'unsafe-inline'` in Content-Security-Policy `script-src`.
**Learning:** Inline scripts and event handlers (like `onclick`) require `'unsafe-inline'`, which defeats the purpose of CSP against XSS.
**Prevention:** Refactor all inline JS to external files and use `addEventListener` inside `DOMContentLoaded`. Remove `'unsafe-inline'` from `script-src`.

## 2026-02-01 - Weak Share Token Entropy
**Vulnerability:** Share tokens were generated using `uuid.uuid4().hex[:12]`, providing only 48 bits of entropy. This made them potentially susceptible to brute-force attacks.
**Learning:** Truncating UUIDs drastically reduces security. Standard `uuid` is for uniqueness, not secrecy.
**Prevention:** Use `secrets.token_urlsafe(16)` for cryptographically secure, high-entropy (128-bit) tokens.
