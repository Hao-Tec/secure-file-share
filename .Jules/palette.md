## 2024-05-24 - [Keyboard Accessible Drag & Drop]
**Learning:** Custom file upload drop zones that hide the native file input are inaccessible to keyboard users by default. They require manual `tabindex="0"`, `role="button"`, and a JS `keydown` handler for Enter/Space to trigger the hidden input.
**Action:** When creating or maintaining custom file inputs, always verify keyboard navigation. Ensure the interactive container is focusable and responds to standard activation keys.

## 2024-05-25 - [Attribute Injection in Dynamic HTML]
**Learning:** Using generic HTML escaping (`escapeHtml`) for attribute values in dynamic template strings is unsafe and breaks UI when data contains quotes.
**Action:** Always use a dedicated `escapeAttr` helper that explicitly escapes quotes (`"`, `'`) when interpolating data into HTML attributes in JavaScript.
