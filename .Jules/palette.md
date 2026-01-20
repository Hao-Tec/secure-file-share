## 2024-05-24 - [Keyboard Accessible Drag & Drop]
**Learning:** Custom file upload drop zones that hide the native file input are inaccessible to keyboard users by default. They require manual `tabindex="0"`, `role="button"`, and a JS `keydown` handler for Enter/Space to trigger the hidden input.
**Action:** When creating or maintaining custom file inputs, always verify keyboard navigation. Ensure the interactive container is focusable and responds to standard activation keys.

## 2026-01-20 - [Contextual ARIA Labels & Feedback]
**Learning:** Icon-only buttons (like Copy/Delete) are unusable for screen readers without specific context. A generic "Copy" label is insufficient in a list of files; it must be "Copy filename [name]". Also, visual feedback for copy actions (changing icon to checkmark) significantly improves confidence for all users.
**Action:** Always append dynamic content names to `aria-label` in lists. Use temporary icon swaps (lock width to prevent reflow) for immediate action feedback.
