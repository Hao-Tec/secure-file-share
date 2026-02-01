## 2024-05-23 - DOM Manipulation Bottlenecks
**Learning:** Appending elements to the DOM individually inside a loop triggers a reflow/repaint for each iteration, which is a major performance bottleneck for lists.
**Action:** Use `DocumentFragment` to batch DOM updates. Build the entire subtree in the fragment and append it to the DOM once.

## 2024-05-23 - Ephemeral Testing
**Learning:** Creating temporary mock servers and verification scripts is excellent for isolating and testing frontend logic without backend dependencies, but these files MUST be deleted before submission.
**Action:** Always clean up `tests/mock_*.py` and `tests/verify_*.py` files before the final commit.
## 2026-02-01 - DOM vs Regex Escaping
**Learning:** DOM-based HTML escaping (using `textContent`) is unsafe for attribute values as it does not encode quotes, leading to broken HTML and potential injection vulnerabilities. It is also significantly slower (~4-6x) than a single-pass regex replacement in this environment.
**Action:** Use regex-based escaping for both HTML content and attributes. Use a single regex with a replacement map for optimal performance.
