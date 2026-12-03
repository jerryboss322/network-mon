# NetPulse Design System

## Concept

**Product:** NetPulse is a network observability console for NOC engineers and
SREs who keep enterprise and ISP networks healthy.

**Audience:** network operations engineers and site-reliability engineers on
call, who live in front of a status wall and need to read the health of a whole
network in seconds, then drill into any device, alert, or metric.

**One job of the app shell:** give operators an at-a-glance live view of network
health and let them reach any device, alert, topology, or report in one click.

**Signature idea — "Fiber & Phosphor":** the interface borrows the visual
language of a modern NOC signal room. A deep blue-slate canvas (tinted, never
pure black) carries a faint oscilloscope graticule; data is set in crisp
monospace; and a single fiber-optic cyan is reserved for focus, live
indicators, and the one primary action. Status is never decoration: a muted LED
trio (green / amber / red) is used only to encode real state. The memorable
element is the live topology mini-map rendered as glowing fiber links on a
graticule — the one thing that could only belong to a network console.

**Deliberate departure from first instinct:** the obvious NOC look is near-black
with acid-green phosphor. We reject that (a known AI default) in favour of
blue-slate + cyan, with green demoted to a status-only role.

## Palette (chosen: A — Fiber & Phosphor)

Selected after comparing four candidates with the palette lab
(`~/.config/kilo/tools/palette-lab.mjs`). Candidate A passed every WCAG contrast
check (text 15.76:1, muted 6.34:1, accent 10.36:1, button label 10.50:1) and had
the widest accent/background hue separation (52°). The rejected candidates:
warm-charcoal + amber (flagged as the most common AI palette), a light
paper-terminal (button-label contrast failed), and a near-monochrome slate
(muted contrast failed).

Roles (OKLCH-informed, neutrals tinted toward the brand hue ~263):

| Role | Hex | Use |
| --- | --- | --- |
| `bg` | `#0b1220` | app canvas (blue-slate, not black) |
| `surface` | `#131c2e` | panels, cards, tables |
| `raised` | `#1b2740` | hover, popovers, selected rows |
| `line` | `#243352` | borders, dividers, graticule |
| `text` | `#e6ecf5` | primary text |
| `muted` | `#8a97ad` | secondary text, labels |
| `accent` | `#22d3ee` | focus rings, primary action, live links |
| `on-accent` | `#04121a` | text/icon on accent |
| `ok` | `#34d399` | status: healthy / operational (data only) |
| `warn` | `#fbbf24` | status: degraded / warning (data only) |
| `crit` | `#f87171` | status: critical / down (data only) |
| `info` | `#60a5fa` | status: informational (data only) |

60% neutral (bg/surface/line) / 30% text+muted / 10% accent. Accent is never
used to fill large section backgrounds.

## Typography

- **Display / UI:** `Inter` (variable) — plain, well-spaced, high legibility at
  dashboard density.
- **Data / code:** `JetBrains Mono` (variable) — used only for real data,
  metrics, CLI output, and IDs (never as decoration).
- Body ≥ 14px (dense console) with 1.5 line-height; metric numerals use tabular
  mono. Fluid `clamp()` for page titles.

## Tokens

All values live as CSS variables in `src/index.css` (`--np-*`) and are exposed
to Tailwind via `tailwind.config.ts`. Components use tokens only — no hardcoded
hex in components. Radius: panels 10px, controls 8px. Spacing on a 4px base.
Motion: 150–300ms UI feedback, one 700ms hero trace, `prefers-reduced-motion`
respected.

## Craft layer

- Faint graticule/scanline texture on the canvas (SVG/CSS, very low opacity).
- Live topology mini-map with animated fiber links (the signature).
- LED status dots with a soft pulse for live/healthy state.
- Custom focus ring in accent; designed empty/error states; `theme-color`.

## Design-lint justifications

- **`.np-label` uppercase tracking (HIGH "eyebrow"):** retained on purpose. It is
  only applied to real category and field labels (nav sections "Monitor"/"Manage",
  form field names, stat-card captions) that encode information, never as a
  decorative eyebrow above a headline. This is the permitted use in the slop
  check.
- **Inter (MED "default-fonts"):** chosen deliberately from a shortlist (Inter
  variable for UI density + JetBrains Mono for data) and recorded above; it is the
  workhorse UI face, paired with a distinct data face, not a default fallback.