## 2026-02-02 - [High] DOM-based XSS in escapeHtml

**Vulnerability:** The `escapeHtml` function in `static/js/script.js` relied on `div.textContent` and `div.innerHTML` to escape text. While this escapes HTML tags (`<`, `>`) and ampersands, it does *not* escape quotes (`"`, `'`) unless they are part of an attribute value *during serialization*. When the result of `escapeHtml` was used inside an attribute value (e.g., `data-tooltip="${escapeHtml(file.name)}"`), a malicious filename containing a double quote (e.g., `test" id="injected`) could break out of the attribute and inject new attributes (Attribute Injection), allowing for potential XSS or DOM manipulation.

**Learning:** DOM-based escaping via `textContent`/`innerHTML` is insufficient for attribute contexts because the browser's serialization does not aggressively encode quotes in text nodes.

**Prevention:** Always use a regex-based replacement that explicitly escapes `&`, `<`, `>`, `"`, and `'` when sanitizing untrusted input for use in HTML attributes or content.
