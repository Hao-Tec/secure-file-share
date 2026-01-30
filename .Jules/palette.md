## 2024-05-24 - [Keyboard Accessible Drag & Drop]
**Learning:** Custom file upload drop zones that hide the native file input are inaccessible to keyboard users by default. They require manual `tabindex="0"`, `role="button"`, and a JS `keydown` handler for Enter/Space to trigger the hidden input.
**Action:** When creating or maintaining custom file inputs, always verify keyboard navigation. Ensure the interactive container is focusable and responds to standard activation keys.

## 2026-01-30 - [Contextual Labels for Dynamic Lists]
**Learning:** Icon-only buttons in dynamic lists (like file tables) are ambiguous to screen readers if they lack specific context. A generic "Delete" label repeated multiple times is confusing.
**Action:** When generating lists of items with actions, always construct unique `aria-label` attributes that include the specific item name (e.g., "Delete report.pdf" instead of just "Delete").
