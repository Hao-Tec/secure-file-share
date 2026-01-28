## 2024-05-24 - [Keyboard Accessible Drag & Drop]
**Learning:** Custom file upload drop zones that hide the native file input are inaccessible to keyboard users by default. They require manual `tabindex="0"`, `role="button"`, and a JS `keydown` handler for Enter/Space to trigger the hidden input.
**Action:** When creating or maintaining custom file inputs, always verify keyboard navigation. Ensure the interactive container is focusable and responds to standard activation keys.

## 2026-01-28 - [Dynamic List Action Buttons]
**Learning:** In dynamic lists (like file tables), icon-only action buttons are often inaccessible to screen readers because they lack context (e.g., which file is being deleted).
**Action:** Always add dynamic `aria-label` attributes that include the item name (e.g., "Delete file report.pdf") when generating lists via JavaScript.
