## 2024-05-24 - [Keyboard Accessible Drag & Drop]
**Learning:** Custom file upload drop zones that hide the native file input are inaccessible to keyboard users by default. They require manual `tabindex="0"`, `role="button"`, and a JS `keydown` handler for Enter/Space to trigger the hidden input.
**Action:** When creating or maintaining custom file inputs, always verify keyboard navigation. Ensure the interactive container is focusable and responds to standard activation keys.

## 2026-02-01 - [Dynamic List Accessibility & Security]
**Learning:** Dynamic lists with icon-only buttons need unique aria-labels for context (e.g., "Delete report.pdf" vs "Delete"). Additionally, using DOM-based HTML escaping (`textContent`) for attribute values is unsafe as it fails to escape quotes, leading to injection vulnerabilities.
**Action:** Always include the item name in aria-labels for list actions. Use regex-based replacement (escaping `&`, `<`, `>`, `"`, `'`) for safe HTML escaping in JavaScript.
