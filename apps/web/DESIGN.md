---
name: QuantaFeed
description: Minimal matte-carbon visual workspace and daylight counterpart for Post-Quantum Cryptography auditing with Simple and Technical modes.
colors:
  brand-coral: "#F05A4E"
  primary-action: "#F3F3F6"
  carbon-ground: "#0E0E10"
  carbon-sidebar: "#131316"
  carbon-surface: "#161619"
  carbon-elevated: "#1D1E22"
  hairline-border: "#23242A"
  strong-border: "#32343D"
  ink-primary: "#F3F3F6"
  ink-secondary: "#A2A4B0"
  ink-muted: "#767885"
  daylight-ground: "#F7F8FA"
  daylight-surface: "#FFFFFF"
  daylight-ink: "#101216"
  signal-safe: "#22C58B"
  signal-interim: "#F5B73B"
  signal-exposed: "#F05A4E"
  signal-inconclusive: "#8C8E9B"
typography:
  display:
    fontFamily: "Hanken Grotesk"
    fontSize: "2.5rem"
    fontWeight: 700
    lineHeight: 1.1
    letterSpacing: "-0.03em"
  headline:
    fontFamily: "Hanken Grotesk"
    fontSize: "1.125rem"
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: "-0.015em"
  body:
    fontFamily: "Hanken Grotesk"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontFamily: "Red Hat Mono"
    fontSize: "0.75rem"
    fontWeight: 500
    lineHeight: 1.4
rounded:
  sm: "8px"
  md: "10px"
  lg: "14px"
  pill: "999px"
spacing:
  xs: "6px"
  sm: "12px"
  md: "18px"
  lg: "24px"
  xl: "40px"
components:
  button-primary:
    backgroundColor: "{colors.brand-coral}"
    textColor: "#FFFFFF"
    rounded: "{rounded.md}"
    height: "46px"
  button-white:
    backgroundColor: "{colors.primary-action}"
    textColor: "{colors.carbon-ground}"
    rounded: "{rounded.pill}"
    height: "36px"
  card-surface:
    backgroundColor: "{colors.carbon-surface}"
    textColor: "{colors.ink-primary}"
    rounded: "{rounded.lg}"
---

# Design System: QuantaFeed

<!-- impeccable:design-map -->
Name: QuantaFeed
Colors: accent: brand-coral #F05A4E; ground: #0E0E10; surface: #161619; safe: #22C58B; interim: #F5B73B; exposed: #F05A4E
Fonts: Hanken Grotesk (display, headline, body); Red Hat Mono (label, code, addresses)
Layout: Persistent 220px left sidebar (SCAN + EXPLORE + Simple/Technical toggle) paired with a centered 1060px content stage; collapses to sticky mobile top bar + slide-over drawer below 960px.
North Star: "Minimal Visual Security Instrument"

Rules:
- Lead every screen with data figures (Radial Exposure Constellation + central Score Gauge, N-in-M unit icon matrices, Score-as-you-fix trajectory curve, square-block exposure meters, and diverging butterfly comparison bars) before prose.
- Keep Simple mode 100% free of cryptographic jargon while preserving exact wire groups, diffs, and OpenSSL repro commands in Technical mode and expandable row drawers.
- Separate multi-column cards with 1px hairline borders rather than nested cards; never add neon text shadows, radial purple/cyan washes, or all-caps eyebrow kickers above section titles.
- Maintain parity across Dark (default) and Daylight light themes plus clean print-only executive briefs.
