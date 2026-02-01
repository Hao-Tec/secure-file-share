## 2024-05-24 - [Keyboard Accessible Drag & Drop]
**Learning:** Custom file upload drop zones that hide the native file input are inaccessible to keyboard users by default. They require manual `tabindex="0"`, `role="button"`, and a JS `keydown` handler for Enter/Space to trigger the hidden input.
**Action:** When creating or maintaining custom file inputs, always verify keyboard navigation. Ensure the interactive container is focusable and responds to standard activation keys.

## 2026-02-01 - [Secure ARIA Labels for Dynamic Lists]
**Learning:** Icon-only buttons in dynamic lists require explicit `aria-label` attributes containing unique item names for screen reader context. However, inserting filenames into HTML attributes via template literals is unsafe without robust escaping (specifically `"` to `&quot;`), leading to broken attributes and potential XSS.
**Action:** Always include unique context in ARIA labels for list actions and strictly use regex-based escaping (not just `textContent` tricks) when building HTML strings manually.
