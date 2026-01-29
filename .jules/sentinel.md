## 2026-01-29 - Weak Share Token Entropy
**Vulnerability:** Share tokens were generated using truncated UUIDs (`uuid.uuid4().hex[:12]`), providing only ~48 bits of entropy which made them susceptible to brute-force enumeration.
**Learning:** Standard UUIDs are not cryptographically secure secrets, and truncating them further reduces security significantly.
**Prevention:** Always use the `secrets` module (e.g., `secrets.token_urlsafe()`) for generating security-sensitive tokens, ensuring at least 128 bits of entropy.
