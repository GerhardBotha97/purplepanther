# Accessibility and browser support

## Supported browsers

The console targets the latest two stable releases of:

- Chrome / Chromium
- Firefox
- Safari
- Edge

Internet Explorer is not supported. The layout is responsive from 360 px wide;
desktop operations are designed for 1280 px and above.

## Keyboard

- A skip link moves focus directly to the main content.
- Sidebar navigation uses native buttons with `aria-current="page"`.
- The finding drawer traps attention visually, closes with `Escape`, and uses
  `role="dialog"` with `aria-modal="true"`.
- Form controls have associated labels; icon-only controls have accessible names
  or titles.
- Focus-visible outlines are preserved for keyboard users.

## Screen readers and live updates

- The toast uses `role="status"` and `aria-live="polite"`.
- Severity, status, engine, and role badges include readable text, not color
  alone.
- Tables use column headers and readable row order.
- The loading indicator exposes a progressbar role.

## Motion and contrast

- `prefers-reduced-motion` disables shimmer, spin, and transition animations.
- Text and status colors are chosen for contrast against the dark surfaces.
- Status is never conveyed by color alone; badges include text.

## Validation checklist

Before release, verify:

- Keyboard-only walkthrough of login, navigation, filters, triage, and token
  creation.
- Screen-reader pass for the finding drawer and user-management tables.
- 200% browser zoom without loss of function.
- Reduced-motion preference respected.
- Contrast check for badges, muted text, and table headers.
- Responsive check at 360 px, 768 px, 1280 px, and 1440 px.

Automated browser and axe-core checks are planned; the current CI validates
TypeScript and the production build.
