## 2024-05-23 - DOM Manipulation Bottlenecks
**Learning:** Appending elements to the DOM individually inside a loop triggers a reflow/repaint for each iteration, which is a major performance bottleneck for lists.
**Action:** Use `DocumentFragment` to batch DOM updates. Build the entire subtree in the fragment and append it to the DOM once.

## 2024-05-23 - Ephemeral Testing
**Learning:** Creating temporary mock servers and verification scripts is excellent for isolating and testing frontend logic without backend dependencies, but these files MUST be deleted before submission.
**Action:** Always clean up `tests/mock_*.py` and `tests/verify_*.py` files before the final commit.

## 2026-01-31 - DOM vs Regex Escaping
**Learning:** DOM-based HTML escaping (`div.textContent = text; return div.innerHTML`) is significantly slower (~3x) than Regex replacement and, critically, often fails to escape quotes, leaving attributes vulnerable to injection.
**Action:** Use Regex-based escaping helpers (like `escapeHtml` with strict replacement maps) for both performance and security, especially when generating HTML strings for `innerHTML`.
