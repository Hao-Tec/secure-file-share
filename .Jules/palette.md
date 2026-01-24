## 2024-05-24 - [Keyboard Accessible Drag & Drop]
**Learning:** Custom file upload drop zones that hide the native file input are inaccessible to keyboard users by default. They require manual `tabindex="0"`, `role="button"`, and a JS `keydown` handler for Enter/Space to trigger the hidden input.
**Action:** When creating or maintaining custom file inputs, always verify keyboard navigation. Ensure the interactive container is focusable and responds to standard activation keys.

## 2024-05-24 - [Robust Attribute Escaping & Tooltips]
**Learning:** Using `escapeHtml` (innerHTML) for attributes breaks HTML when values contain quotes. Also, custom tooltips that remove `title` attributes can strip accessible names from buttons if `aria-label` isn't provided.
**Action:** Use `escapeAttr` for attributes and ensure icon-only buttons have persistent `aria-label` independent of the visual tooltip mechanism.
