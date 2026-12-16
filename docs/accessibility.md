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
- Finding-title buttons open the finding drawer; rows and cells do not use
  pointer-only click handlers.
- The finding drawer traps focus, closes with `Escape`, locks background
  scrolling, and restores focus to the invoking finding when closed.
- Account and token dialogs use `role="dialog"` with `aria-modal="true"`, trap
  focus, close with `Escape`, lock background scrolling, and restore focus to
  their trigger.
- Form controls have associated labels; icon-only controls use explicit
  `aria-label` accessible names.
- A consistent `:focus-visible` outline is preserved for keyboard users across
  buttons, links, fields, summaries, and custom controls.

## Screen readers and live updates

- The toast lives in a persistent `role="status"` and `aria-live="polite"`
  region so repeated notifications announce reliably.
- Status counts, result summaries, graph status messages, and validation errors
  use appropriate live-region or `role="alert"` semantics.
- Severity, status, engine, and role badges include readable text, not color
  alone.
- Tables use column headers and readable row order.
- Data tables expose labeled search and category filter controls with matching
  result counts, clear-filter actions, and empty-state messages.
- The session history is collapsed behind a native disclosure; the current
  session and other active-session count remain visible without the table rows.
- The loading indicator exposes a progressbar role; loading skeletons expose a
  status role and accessible label.
- Overview compact tables drop secondary columns on narrow screens to avoid
  clipping; full-width data tables scroll inside their own wrapper.

## Motion and contrast

- `prefers-reduced-motion` disables shimmer, spin, and transition animations.
- Text and status colors are chosen for contrast against the dark surfaces.
- Status is never conveyed by color alone; badges include text.

## Functionality graph

- The 3D constellation canvas is decorative for assistive technology
  (`aria-hidden`). The synchronized **List** view provides the same search,
  filters, node selection, explained connections, and linked findings as an
  accessible table with keyboard-focusable buttons.
- When WebGL is unavailable, the console falls back to the list view and
  explains why.
- Node and edge meaning is never encoded by color alone: the subsystem legend,
  edge provenance toggles, provenance badges, risk-severity chips, and finding
  severity labels all include text.
- The risk panel exposes severity totals as keyboard-focusable filter buttons
  and hotspots as buttons; the severity filter is also available as a labeled
  select in the toolbar.
- The repository map roster uses native buttons with `aria-pressed` and a text
  count (for example, "5 maps" or "3 of 5 maps ready") so each per-repository
  map is reachable by keyboard and understandable without color.
- `prefers-reduced-motion` disables camera fly-to animation, ring pulsing,
  star drift, transitions, and loading animations.
- Selected-node details close with `Escape` or the labeled close button.

## Validation checklist

Before release, verify:

- Keyboard-only walkthrough of login, navigation, filters, triage, and token
  creation.
- Screen-reader pass for the finding drawer and user-management tables.
- 200% browser zoom without loss of function.
- Reduced-motion preference respected.
- Functionality graph: keyboard search/filter/list selection, linked finding
  drawer, and WebGL-disabled fallback.
- Contrast check for badges, muted text, and table headers.
- Responsive check at 360 px, 768 px, 1280 px, and 1440 px.

Automated browser and axe-core checks are planned; the current CI validates
TypeScript and the production build.
