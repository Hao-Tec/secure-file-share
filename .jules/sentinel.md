## 2026-02-01 - Fix DOM-based HTML escaping vulnerability
**Vulnerability:** The `escapeHtml` function used `document.createElement('div').textContent` to escape text. While this escapes `<` and `>`, it does NOT escape quotes (`"` or `'`), leaving the application vulnerable to Attribute Injection XSS if the output is used in an HTML attribute.
**Learning:** DOM-based escaping via `textContent` is insufficient for attribute contexts. It is also slower and requires a DOM environment.
**Prevention:** Always use a regex-based replacement that explicitly handles `&`, `<`, `>`, `"`, and `'` for generic HTML escaping.
