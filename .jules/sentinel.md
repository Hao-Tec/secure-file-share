## 2026-02-04 - DOM-Based HTML Escaping Pitfall
**Vulnerability:** The `escapeHtml` function used `document.createElement('div').textContent = text; return div.innerHTML` to sanitize user input. While this escapes `<` and `>`, it **does not** escape quotes (`"` or `'`). When this function was used to populate HTML attributes (e.g., `data-tooltip="${escapeHtml(filename)}"`), it allowed for attribute injection and XSS.
**Learning:** Never trust DOM methods like `textContent` for attribute escaping. They are designed for text node content, not attribute values. Context matters!
**Prevention:** Use a dedicated escaping library or a regex replacement that explicitly handles `&`, `<`, `>`, `"`, and `'`.
