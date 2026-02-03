## 2024-05-24 - [Keyboard Accessible Drag & Drop]
**Learning:** Custom file upload drop zones that hide the native file input are inaccessible to keyboard users by default. They require manual `tabindex="0"`, `role="button"`, and a JS `keydown` handler for Enter/Space to trigger the hidden input.
**Action:** When creating or maintaining custom file inputs, always verify keyboard navigation. Ensure the interactive container is focusable and responds to standard activation keys.

## 2026-02-01 - [Safety of DOM-based Escaping for Attributes]
**Learning:** DOM-based escaping (creating an element and reading `innerHTML`) is unsafe for attribute values because it does not escape quotes (`"` or `'`). This can lead to attribute injection when using the output in template literals (e.g., `aria-label="${escaped}"`).
**Action:** Use regex-based replacement to explicitly escape `&`, `<`, `>`, `"`, and `'` when preparing strings for HTML attributes.
