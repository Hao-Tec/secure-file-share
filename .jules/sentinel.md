# Sentinel's Journal - CRITICAL LEARNINGS ONLY

## 2026-03-01 - Share Token Entropy
**Vulnerability:** The share token was generated using `uuid.uuid4().hex[:12]`, which provides only 48 bits of entropy. This makes it susceptible to brute-force enumeration attacks, potentially leaking file metadata (filename, size, expiry).
**Learning:** Truncating UUIDs significantly reduces entropy. Even if 12 hex characters look random, 16^12 is reachable with modern computing power, especially in a distributed attack.
**Prevention:** Use `secrets.token_urlsafe(nbytes)` to generate high-entropy tokens. `secrets.token_urlsafe(16)` provides 128 bits of entropy (16 bytes) and is safe for URLs.
