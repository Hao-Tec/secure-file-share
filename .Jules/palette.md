## 2024-05-24 - [Keyboard Accessible Drag & Drop]
**Learning:** Custom file upload drop zones that hide the native file input are inaccessible to keyboard users by default. They require manual `tabindex="0"`, `role="button"`, and a JS `keydown` handler for Enter/Space to trigger the hidden input.
**Action:** When creating or maintaining custom file inputs, always verify keyboard navigation. Ensure the interactive container is focusable and responds to standard activation keys.

## 2024-05-25 - [Accessible Icon-Only Buttons]
**Learning:** Replacing native `title` attributes with custom tooltips can strip accessible names from icon-only buttons, leaving screen reader users without context.
**Action:** Always add explicit `aria-label` attributes to icon-only buttons, even if they have tooltips. Ensure dynamic content in attributes (like filenames) is properly escaped for attribute context (escaping quotes) to prevent injection vulnerabilities.
