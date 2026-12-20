# Frontend Rules (PART 16)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never require JavaScript for core functionality, forms, navigation, validation, search, or content display.
- Never add a client-side SPA/router or duplicate server business logic in JavaScript.
- Never add JavaScript when HTML and CSS provide the behavior; every script must name its necessary browser capability.
- Never render untrusted content as raw HTML or bypass the sanitizer/CSP.
- Never use hardcoded colors or one-off styling instead of shared theme tokens and component patterns.
- Never make a desktop-only layout or hide core content at narrow widths.
- Never store credentials or owner tokens in localStorage, IndexedDB, or non-HttpOnly cookies.

## CRITICAL - ALWAYS DO

- Build mobile-first responsive pages that work with JavaScript disabled and use progressive enhancement only.
- Use semantic HTML, accessible names/labels, keyboard operation, visible focus, reduced-motion support, and correct contrast.
- Use shared CSS tokens and component catalog patterns; support dark, light, and automatic themes, plus RTL layouts.
- Render initial data and business logic on the server; client code may enhance only interactions impossible with HTML/CSS.
- Pair public UI routes with their API data and provide complete loading, empty, success, validation, and error states.
- Escape/sanitize all untrusted content and serve private data with private, no-store caching.
- Keep PWA/service-worker offline behavior limited to public pages and version caches safely.
- Keep frontend documentation, translations, and route inventories synchronized with backend behavior.

## Key Rules

- Use IDEA.md for user-visible behavior and AI.md for required implementation constraints.
- Keep forms usable without JavaScript and validate every enhanced state accessibly.

For complete details, see AI.md PART 16.
