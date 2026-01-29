## 2024-05-24 - [Keyboard Accessible Drag & Drop]
**Learning:** Custom file upload drop zones that hide the native file input are inaccessible to keyboard users by default. They require manual `tabindex="0"`, `role="button"`, and a JS `keydown` handler for Enter/Space to trigger the hidden input.
**Action:** When creating or maintaining custom file inputs, always verify keyboard navigation. Ensure the interactive container is focusable and responds to standard activation keys.

## 2026-05-21 - [Unsafe Attribute Escaping]
**Learning:** The existing `escapeHtml` helper relied on `innerHTML` serialization, which often fails to escape double quotes (`"`). This renders it unsafe for use inside HTML attributes (e.g., `data-name="${escapeHtml(name)}"`), leading to broken markup when inputs contain quotes.
**Action:** Use a dedicated `escapeAttr` helper that explicitly replaces `"`, `'`, `&`, `<`, and `>` with entities for any values injected into HTML attributes.

## 2026-05-21 - [Dynamic List Context]
**Learning:** Icon-only buttons in dynamic lists lack sufficient context for screen readers. A generic label like "Delete" fails WCAG Link Purpose criteria when repeated.
**Action:** Always include the specific item name in the `aria-label` (e.g., `aria-label="Delete file report.pdf"`) to provide necessary context.
