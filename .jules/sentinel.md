## 2024-10-24 - [Attribute Injection XSS in Frontend]
**Vulnerability:** Found Reflected XSS vulnerability in `static/js/script.js` where `file.name` was inserted into `data-tooltip` and other attributes using `escapeHtml`.
**Learning:** The existing `escapeHtml` function (likely using DOM node textContent) did not escape double quotes, allowing payloads like `foo" onmouseover="alert(1)` to break out of the attribute context.
**Prevention:** Introduced `escapeAttr` helper to explicitly escape `"`, `'`, `<`, `>`, and `&`. Always differentiate between "text context" (use `escapeHtml`) and "attribute context" (use `escapeAttr`).
