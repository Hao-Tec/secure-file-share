## 2026-01-28 - [Keyboard Accessible Drag & Drop]
**Learning:** Custom file upload drop zones that hide the native file input are inaccessible to keyboard users by default. They require manual `tabindex="0"`, `role="button"`, and a JS `keydown` handler for Enter/Space to trigger the hidden input.
**Action:** When creating or maintaining custom file inputs, always verify keyboard navigation. Ensure the interactive container is focusable and responds to standard activation keys.

## 2026-01-30 - [Safe Attribute Escaping & ARIA Labels]
**Learning:** DOM-based HTML escaping (like `div.textContent = text; return div.innerHTML`) is NOT safe for attribute values because it does not escape quotes (`"` or `'`). This can break the HTML structure and functionality when attributes contain quotes.
**Action:** Always use a regex-based `escapeAttr` function that handles quotes (`"`, `'`) and special characters (`&`, `<`, `>`) when injecting dynamic values into HTML attributes. Also, ensure icon-only buttons have descriptive `aria-label` attributes that include specific context (e.g., "Delete file.txt" instead of just "Delete").
