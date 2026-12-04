---
name: QuantaFeed
description: Matte Carbon Precision Instrument and Daylight Precision Grid design system for Post-Quantum Cryptography readiness auditing.
colors:
  primary-action: "#FFFFFF"
  primary-action-ink: "#141416"
  primary-action-hover: "#E6E6EB"
  carbon-ground: "#141416"
  carbon-chassis: "#1D1E21"
  carbon-elevated: "#232428"
  carbon-subtle: "#18191C"
  carbon-hover: "#27282D"
  carbon-code: "#111214"
  obsidian-bar: "#000000"
  hairline-border: "#2B2C32"
  strong-border: "#3A3B44"
  focus-ring: "#E4E4EA"
  ink-primary: "#F4F4F6"
  ink-secondary: "#A6A7B2"
  ink-muted: "#848594"
  daylight-ground: "#FFFFFF"
  daylight-elevated: "#F8F9FB"
  daylight-subtle: "#F4F5F8"
  daylight-border: "#E4E7EC"
  daylight-ink: "#0A0D12"
  signal-safe: "#10B981"
  signal-hybrid: "#34D399"
  signal-interim: "#F59E0B"
  signal-exposed: "#EF4444"
  signal-inconclusive: "#9A9AA8"
typography:
  display:
    fontFamily: "'Hanken Grotesk', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif"
    fontSize: "2.5rem"
    fontWeight: 600
    lineHeight: 1.09
    letterSpacing: "-0.032em"
  headline:
    fontFamily: "'Hanken Grotesk', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif"
    fontSize: "1.25rem"
    fontWeight: 600
    lineHeight: 1.3
    letterSpacing: "-0.025em"
  title:
    fontFamily: "'Hanken Grotesk', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif"
    fontSize: "0.9375rem"
    fontWeight: 600
    lineHeight: 1.35
    letterSpacing: "-0.015em"
  body:
    fontFamily: "'Hanken Grotesk', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.55
    letterSpacing: "0em"
  label:
    fontFamily: "'Red Hat Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
    fontSize: "0.75rem"
    fontWeight: 500
    lineHeight: 1.4
    letterSpacing: "0.01em"
rounded:
  xs: "4px"
  sm: "6px"
  md: "8px"
  lg: "10px"
spacing:
  xs: "6px"
  sm: "12px"
  md: "16px"
  lg: "24px"
  xl: "42px"
components:
  button-primary:
    backgroundColor: "{colors.primary-action}"
    textColor: "{colors.primary-action-ink}"
    rounded: "{rounded.sm}"
    padding: "0 16px"
    height: "36px"
  button-primary-hover:
    backgroundColor: "{colors.primary-action-hover}"
    textColor: "{colors.primary-action-ink}"
  button-secondary:
    backgroundColor: "{colors.carbon-elevated}"
    textColor: "{colors.ink-primary}"
    rounded: "{rounded.sm}"
    padding: "0 13px"
    height: "34px"
  input-command:
    backgroundColor: "{colors.carbon-chassis}"
    textColor: "{colors.ink-primary}"
    rounded: "{rounded.md}"
    padding: "6px 6px 6px 14px"
  chip-benchmark:
    backgroundColor: "{colors.carbon-chassis}"
    textColor: "{colors.ink-secondary}"
    rounded: "{rounded.sm}"
    padding: "0 9px"
    height: "29px"
  card-instrument:
    backgroundColor: "{colors.carbon-chassis}"
    textColor: "{colors.ink-primary}"
    rounded: "{rounded.lg}"
    padding: "0"
  bar-cta-obsidian:
    backgroundColor: "{colors.obsidian-bar}"
    textColor: "{colors.ink-primary}"
    height: "46px"
---

# Design System: QuantaFeed

## Overview

**Creative North Star: "The Matte Carbon Precision Instrument"**

QuantaFeed is built as a calm, high-precision measurement instrument rather than a cybersecurity fear dashboard. Its visual world sits beside modern developer and data tools like Stripe, Cloudflare Radar, Raycast, and Vercel: tactile matte neutral carbon surfaces, genuine `1px` architectural container boundaries, disciplined proportional typography, and flat surgical status signals that carry meaning without theatrical neon glow. Every visual decision serves immediate comprehension — letting a non-technical founder read a company's quantum-readiness gap in one second from data figures alone, while keeping wire-level cryptographic evidence one click away in Technical mode.

The default Matte Carbon theme pairs a matte neutral charcoal ground with a stepped instrument chassis and an edge-to-edge pure-black action bar, balanced by an alternate Daylight Precision Grid light theme for bright offices and executive print briefs. Both themes reject decorative wallpaper, purple or cyan atmospheric casts, glassmorphic haze, and literal cartoon metaphors in favor of real data hierarchy and calm authority.

**Key Characteristics:**
- Tactile matte neutral carbon default theme paired with an equally crisp Daylight Precision Grid light theme.
- Figure-first comprehension: live SVG score rings, bold proportional distribution bars, and five-segment row strength meters carry the argument before prose.
- Zero-jargon Simple mode by default for founders and executives, paired with a one-click Technical mode exposing raw protocol proof.
- Flat surgical semantic signals reserved exclusively for real cryptographic status — never used as brand wallpaper or glow halos.
- Real `1px` structural container dividers framing the hero split and horizon rail instead of decorative tiled background grids.

## Colors

The palette is strictly neutral monochrome chrome interrupted only by flat, high-contrast semantic signals that communicate real cryptographic verdicts.

### Primary
- **Pure White Action** (`#FFFFFF` dark / `#0A0D12` daylight): Used exclusively for the primary scan submit button and active high-priority CTA actions, ensuring unmistakable focal weight without colored brand noise.
- **Luminous Ink** (`#F4F4F6` dark / `#0A0D12` daylight): Primary typography, active score ring stroke, and brand wordmark.

### Neutral
- **Matte Carbon Ground** (`#141416` dark / `#FFFFFF` daylight): Primary page canvas and sticky masthead surface.
- **Instrument Chassis** (`#1D1E21` dark / `#FFFFFF` daylight): Elevated cards, live exposure instrument frame, benchmark table, and command input shell.
- **Elevated Control Surface** (`#232428` dark / `#F8F9FB` daylight): Secondary buttons, active workspace tabs, and mode toggle pills.
- **Subtle Recessed Fill** (`#18191C` dark / `#F4F5F8` daylight): Table headers, pill wells, and quiet row expansion chrome.
- **Obsidian CTA Bar** (`#000000` dark / `#0A0D12` daylight): Signature full-width edge-to-edge bottom action bar integrated into the primary live instrument card.
- **Architectural Hairline** (`#2B2C32` dark / `#E4E7EC` daylight): Genuine `1px` container borders, hero column split divider, horizon rail border, and table row rules.
- **Strong Structural Border** (`#3A3B44` dark / `#CBD2DC` daylight): Outer chassis frames for interactive cards and focused input containers.
- **Secondary & Muted Ink** (`#A6A7B2` and `#848594` dark / `#4B5563` and `#5F6B7A` daylight): Supporting descriptions, row metadata, and inactive navigation links calibrated to maintain WCAG AA contrast.

### Semantic Signals
- **Quantum-Safe Emerald** (`#10B981` dark / `#0B7A4B` daylight) and **Hybrid Mint** (`#34D399` dark / `#0F766E` daylight): Verified post-quantum or RFC 10024 hybrid protection.
- **Interim Amber** (`#F59E0B` dark / `#A16207` daylight): Temporary stronger classical bridge or milestone countdown callouts.
- **Needs-Upgrade Crimson** (`#EF4444` dark / `#C42029` daylight): Flagged classical endpoints, weak keys, or exposed hosts requiring scheduled upgrades.
- **Inconclusive Slate** (`#9A9AA8` dark / `#4B5563` daylight): Unchecked, timed-out, or neutral informational states.

### Named Rules
**The Zero-Glow Signal Rule.** Semantic green, amber, and red appear only on flat geometric data elements (dots, proportional bars, strength segments, verdict pills, and 2px top panel rules). Never apply colored radial gradients, neon shadows, or ambient background washes.

**The Monochrome Chrome Rule.** Navigation, focus rings, icons, and primary CTAs remain strictly neutral white/ink and charcoal so that when emerald or crimson appears on a host row, the eye reads it as a measured measurement rather than decoration.

## Typography

**Display Font:** Hanken Grotesk (self-hosted variable WOFF2, weights 100–900, fallback `-apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif`)
**Body Font:** Hanken Grotesk (self-hosted variable WOFF2)
**Label/Mono Font:** Red Hat Mono (self-hosted variable WOFF2, weights 100–900, fallback `ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace`)

**Character:** Hanken Grotesk provides crisp modern geometric clarity with restrained semi-bold headlines and calm tabular numerals, while Red Hat Mono supplies technical precision strictly for domains, CLI commands, cipher identifiers, and wire-level diffs without turning prose into terminal cosplay.

### Hierarchy
- **Display** (`600` weight, `clamp(30px, 2.85vw, 40px)`, `1.09` line-height, `-0.032em` tracking): Two-line landing hero headline locked to immediate comprehension.
- **Score Numeral** (`500` weight, `30px` on hero card / `28px` on report ring, `1.02` line-height, `tabular-nums`): Calm, precision-instrument weight rather than heavy poster numerals.
- **Headline** (`600` weight, `20px`, `1.3` line-height, `-0.025em` tracking): Section titles on home benchmarks, report views, and advisory guide.
- **Title** (`600` weight, `14.5px–17px`, `1.35` line-height): Card titles, playbook headings, and fix row headlines.
- **Body** (`400` weight, `14px–15px`, `1.55` line-height, max measure `46ch–68ch`): Plain-English descriptions and inline row explanations.
- **Mono Telemetry** (`500` weight, `11.5px–12.5px`, `tabular-nums`): Domain chips, negotiated TLS groups, hex codepoints, CLI commands, and unified config diffs.

### Named Rules
**The Proportional-Default Rule.** Host names, role pills, distribution counts, and action labels inside the primary instrument card stay in proportional Hanken Grotesk; reserve Red Hat Mono strictly for benchmark chips, code diffs, CLI commands, and Technical-mode wire telemetry.

**The Zero-Eyebrow Rule.** Never stack small all-caps tracked kicker labels above section or card titles. Let the heading and data figure open each container directly.

## Layout

The application uses a centered architectural frame capped at `1180px` (`--max-width`) inside a full-bleed matte canvas, anchored by a sticky `54px` hairline masthead. On the landing surface, the hero occupies an asymmetric two-column split (`1.08fr` left command/thesis column, `0.92fr` right live instrument card) separated by a real `1px` vertical architectural border and terminated cleanly above the fold by a full-width `1px` horizontal border and quiet `2027 — 2030 — 2035` milestone rail. Below the rail sits the five-row live company benchmark ledger.

Operational views (`DomainReportView`, `CompareView`, `LeaderboardView`, `NsaAdvisoryGuide`) keep a compact top search bar above single-column stacked panels, sticky workspace tabs, and hairline-divided multi-column quick-win strips (never nested cards inside cards). Responsive collapse happens cleanly at `1060px` (tighter hero padding), `960px` (single-column hero and report grids), `780px` (mobile drawer navigation), and `600px` (compact `84px` ring, wrapping title row, and `8px` five-segment strength bars that stay visible on 390px screens).

## Elevation & Depth

Depth is conveyed through a deliberate hybrid of stepped tonal layering (`#141416` ground -> `#1D1E21` chassis -> `#232428` elevated controls) bordered by crisp `1px` hairlines, plus restrained physical black drop shadows on primary instrument surfaces and popovers. Shadows are strictly neutral black with vertical offset — never tinted or glowing.

### Shadow Vocabulary
- **Instrument Chassis Shadow** (`box-shadow: 0 24px 48px -12px rgba(0, 0, 0, 0.62), 0 4px 12px rgba(0, 0, 0, 0.38)`): Anchors the primary live exposure instrument card above the matte carbon ground.
- **Standard Card Shadow** (`box-shadow: 0 2px 6px rgba(0, 0, 0, 0.32)`): Subtle physical grounding on benchmark tables, report panels, and fix cards.
- **Subtle Control Shadow** (`box-shadow: 0 1px 2px rgba(0, 0, 0, 0.28)`): Tactile separation for active workspace tabs and toggles.
- **Popover & Modal Shadow** (`box-shadow: 0 18px 40px -8px rgba(0, 0, 0, 0.68)`): Floating export menus, mobile drawer, and extension modal sheet.

### Named Rules
**The No-Nested-Card Rule.** Multi-column content inside a panel (such as the Fix Playbook's quick-win steps) separates columns with `1px` hairline dividers on transparent ground rather than placing bordered mini-cards inside a bordered parent card.

## Shapes

Corners follow a tight, restrained architectural progression: `4px` (`--radius-xs`) for micro pills, badges, and keyboard hints; `6px` (`--radius-sm`) for buttons, benchmark chips, and mode toggles; `8px` (`--radius-md`) for inputs, fix rows, and standard panels; `10px` (`--radius-lg`) for primary instrument cards and modals. Data visualizations use flat, crisp rectilinear segments (`16px` proportional distribution bar with `4px` radius, `15px x 4px` strength bar ticks with `1px` radius) and flat-capped (`stroke-linecap="butt"`) SVG ring arcs that sweep smoothly on initial render (`0.85s cubic-bezier(0.22, 1, 0.36, 1)`, disabled under `prefers-reduced-motion: reduce`).

## Components

Every component prioritizes scannable state clarity, crisp 1px borders, and effortless keyboard/pointer feedback.

### Buttons
- **Shape:** Crisp architectural rectangle (`6px` radius).
- **Primary:** Solid pure white fill (`#FFFFFF`) with Matte Carbon ink (`#141416`), `600` weight, `36px` height on hero submit (`32px` compact), subtle shift to `#E6E6EB` on hover. Inverted to `#0A0D12` fill / `#FFFFFF` ink in Daylight mode.
- **Secondary / Ghost:** Elevated charcoal (`#232428`) with `1px` hairline border (`#2B2C32`) shifting to `#27282D` + `#3A3B44` border on hover; ghost buttons stay transparent until hover. Focus states always render a `2px solid #E4E4EA` focus-visible outline with `2px` offset.

### Chips
- **Style:** Single-row live benchmark chips (`29px` height, `6px` radius, `#1D1E21` surface, `1px solid #2B2C32` border) pairing a monospace domain name with a flat semantic score badge (`#10B981`, `#F59E0B`, or `#EF4444` text on a 12%-opacity semantic well).
- **State:** Hover lifts background to `#27282D`, strengthens border to `#3A3B44`, and brightens text to `#F4F4F6`.

### Cards / Containers
- **Corner Style:** `10px` radius on hero instrument cards and report overviews; `8px` radius on operational fix cards and lock-ladder panels.
- **Background & Border:** `#1D1E21` surface framed by `1px solid #2B2C32` (or `#3A3B44` on primary interactive chassis). Advisory classification cards use a flat `2px` semantic top rule on matte `#1D1E21` rather than full tinted washes.
- **Internal Padding:** `20px 22px` on primary headers, `11px 22px` on interactive host rows, tightening to `16px` / `10px 14px` below `600px`.

### Inputs / Fields
- **Style:** Integrated command-palette box (`8px` radius, `#1D1E21` fill, `1px solid #3A3B44`) containing a leading search icon, monospace domain field, keyboard `/` hint (swapping dynamically to a live intent badge as the user types), clear button, and inline solid white submit button.
- **Focus:** Border shifts to `#E4E4EA` with a subtle `2px` neutral focus halo (`rgba(244, 244, 246, 0.08)`).

### Navigation
- **Masthead:** Sticky `54px` bar on `#141416` with a `1px` bottom hairline, bespoke hexagonal monochrome logo mark (`#1D1E21` frame, `#F4F4F6` geometry, `#10B981` center dot), quiet icon+label links (`Top Sites`, `Compare`, `Why it matters`, `Extension`, `Open File`), a segmented `Simple | Technical` mode toggle, and a Daylight/Carbon theme switch. Collapses cleanly to a mobile drawer below `780px`.

### Live Exposure Instrument Card (Signature Component)
- **Structure:** Three vertically stacked bands inside a single `10px` Matte Carbon chassis (`#1D1E21`, `1px solid #3A3B44`, Instrument Shadow):
  1. **Score & Distribution Header:** `98px` SVG score ring (`55 / 100` in weight `500`), sample domain header with quiet `Full report →` link, bold `16px` flat proportional safe/exposed bar, and aligned count labels.
  2. **Expandable Host Strength Ledger:** Six interactive rows (`acme.example`, `www`, `api`, `auth`, `vpn`, `mail`) each pairing proportional host name, `8px` status dot, five-segment strength bar (`15px x 4px`, compact `8px x 4px` on mobile), role pill, and chevron disclosing plain-English or wire-level fix guidance inline.
  3. **Edge-to-Edge Obsidian CTA Bar:** Full-width `46px` `#000000` integrated footer button (`Copy AI Fix Prompt`) flush with the bottom edge of the chassis.

## Do's and Don'ts

### Do:
- **Do** keep `Simple` mode 100% free of cryptographic, protocol, and infrastructure jargon (no `X25519MLKEM768`, `TLS 1.3`, `CNSA 2.0`, `MTA-STS`, `DKIM`, `P-256`, `APIs`, `VPNs`, `Nginx`, `Terraform`) while keeping exact wire telemetry and diffs one click away in `Show fix` or `Technical` mode.
- **Do** keep every figure on the landing page reconciled 100% with the live or offline report data (`acme.example` = `55 / 100`, `2 safe`, `4 need upgrade`).
- **Do** structure major page splits with real `1px` CSS borders on layout containers (`#2B2C32`) rather than decorative tiled background images.
- **Do** keep visual strength indicators visible on narrow mobile viewports (`390px`) by scaling segment width (`8px`) rather than hiding data columns.
- **Do** preserve both Matte Carbon (`dark`) and Daylight Precision (`light`) token parity, plus the print-ready executive brief stylesheet.

### Don't:
- **Don't** add radial cyan/purple background glows, neon text shadows, glassmorphic backdrop blurs, or tiled CSS `linear-gradient` grid wallpaper.
- **Don't** stack uppercase tracked eyebrow kickers above section or card headings.
- **Don't** nest bordered cards inside bordered cards; use hairline-divided borderless columns instead.
- **Don't** use literal cartoon metaphors (physical doors, clouds, trains, or shields-with-lightning) in place of clean data figures.
- **Don't** surface terminal commands (`$ npx quantafeed-pqc-scan`) on the Simple-mode landing hero; reserve CLI commands for Technical mode, local-repo panels, and copyable developer prompts.
