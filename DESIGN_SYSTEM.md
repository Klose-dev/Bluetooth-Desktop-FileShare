---
name: "Bluetooth Desktop FileShare — Design System"
description: "Dark navy and electric-blue Windows desktop design system for Bluetooth Desktop FileShare."
---

## Overview

Bluetooth Desktop FileShare is a secure Windows desktop utility for sharing files and sending private messages between authorized computers over Bluetooth. Its visual language is **Corporate / Modern** with a focused dark-mode desktop aesthetic: deep navy surfaces, crisp white typography, electric-blue interactive accents, and subtle elevation that feels native to modern Windows desktop applications.

## Colors

The palette is anchored in a deep navy background (`#071325`) with subtle electric-blue accents (`#0078D4` and `#3B93F1`). Interactive primary actions use `#0078D4` with pure white text (`#FFFFFF`), while text links and focus highlights use bright sky-blue (`#A3C9FF`) for effortless legibility on dark navy cards.

```yaml
colors:
  electric-blue: "#3B93F1"
  pure-white: "#FFFFFF"
  success: "#15803D"
  on-success: "#FFFFFF"
  success-container: "#DCFCE7"
  on-success-container: "#14532D"
  warning: "#B45309"
  on-warning: "#FFFFFF"
  warning-container: "#FEF3C7"
  on-warning-container: "#78350F"
  light:
    primary: "#005FAA"
    on-primary: "#FFFFFF"
    primary-container: "#0078D4"
    on-primary-container: "#FFFFFF"
    secondary: "#456084"
    on-secondary: "#FFFFFF"
    secondary-container: "#D3E3FF"
    on-secondary-container: "#101C2E"
    error: "#A83639"
    on-error: "#FFFFFF"
    error-container: "#FFDAD8"
    on-error-container: "#881D24"
    background: "#F4F7FC"
    on-background: "#101C2E"
    surface: "#F4F7FC"
    surface-container-lowest: "#FFFFFF"
    surface-container-low: "#F0F3FF"
    surface-container: "#E7EEFF"
    surface-container-high: "#DFE8FF"
    on-surface: "#101C2E"
    on-surface-variant: "#404752"
    outline: "#717783"
    outline-variant: "#C0C7D4"
  dark:
    primary: "#A3C9FF"
    on-primary: "#00315C"
    primary-container: "#0078D4"
    on-primary-container: "#FFFFFF"
    secondary: "#ADC8F2"
    on-secondary: "#143153"
    secondary-container: "#2D486B"
    on-secondary-container: "#D3E3FF"
    error: "#FFB3B0"
    on-error: "#670211"
    error-container: "#881D24"
    on-error-container: "#FFDAD8"
    background: "#071325"
    on-background: "#FFFFFF"
    surface: "#071325"
    surface-container-lowest: "#030E20"
    surface-container-low: "#101C2E"
    surface-container: "#142032"
    surface-container-high: "#1F2A3D"
    surface-container-highest: "#2A3548"
    on-surface: "#FFFFFF"
    on-surface-variant: "#C0C7D4"
    outline: "#8A919E"
    outline-variant: "#404752"
```

## Typography

Because Segoe UI is a proprietary Windows system font unavailable on Google Fonts, this system pairs **Wix Madefor Display** for crisp application titles with **Lato**—a clean Humanist sans-serif closely aligned with Segoe UI's open proportions and legibility—for all UI controls, labels, and body copy. **Source Code Pro** is used for technical metadata such as version numbers.

```yaml
typography:
  headline-lg:
    fontFamily: "Wix Madefor Display"
    fontSize: 28px
    fontWeight: 600
    lineHeight: 34px
    letterSpacing: -0.25px
  headline-md:
    fontFamily: "Wix Madefor Display"
    fontSize: 22px
    fontWeight: 600
    lineHeight: 28px
    letterSpacing: -0.15px
  title-md:
    fontFamily: "Lato"
    fontSize: 16px
    fontWeight: 600
    lineHeight: 24px
    letterSpacing: 0px
  body-md:
    fontFamily: "Lato"
    fontSize: 14px
    fontWeight: 400
    lineHeight: 20px
    letterSpacing: 0px
  body-sm:
    fontFamily: "Lato"
    fontSize: 13px
    fontWeight: 400
    lineHeight: 18px
    letterSpacing: 0px
  label-lg:
    fontFamily: "Lato"
    fontSize: 14px
    fontWeight: 600
    lineHeight: 20px
    letterSpacing: 0.1px
  label-sm:
    fontFamily: "Lato"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 16px
    letterSpacing: 0.2px
  mono-sm:
    fontFamily: "Source Code Pro"
    fontSize: 12px
    fontWeight: 400
    lineHeight: 16px
    letterSpacing: 0.2px
```

## Layout & Spacing

The desktop layout centers a focused single-column authentication card (`max-width: 440px`) within a full-viewport canvas, maintaining generous breathing room around the brand header and footer metadata. A strict 4px/8px spacing grid keeps form controls, validation messages, and action links aligned.

```yaml
spacing:
  gutter-xs: 4px
  gutter-sm: 8px
  gutter-md: 16px
  gutter-lg: 24px
  gutter-xl: 32px
  section: 48px
```

## Elevation & Depth

Hierarchy is established through tonal stepping from the deep navy canvas (`surface`) to the elevated login card (`surface-container`) and recessed input wells (`surface-container-low` / `surface-container-high`), paired with subtle 1px hairline borders (`outline-variant`) and a soft, diffused ambient shadow (`0 24px 48px -12px rgba(0, 0, 0, 0.55)`) that anchors the card cleanly above the electric-blue gradient backdrop.

## Shapes

Corners follow modern Windows desktop conventions: softly rounded card containers (`12px`) and crisp, tactile form inputs and buttons (`8px`), with `4px` on small checkboxes and `full` pills for status indicators.

```yaml
rounded:
  sm: 4px
  DEFAULT: 8px
  md: 12px
  lg: 16px
  full: 9999px
```

## Motion & Micro-interaction

Interactions are crisp and immediate, matching desktop utility expectations. Button hovers, focus rings, and validation state reveals transition smoothly without layout shifts.

```yaml
motion:
  state-change:
    duration: 120ms
    delay: 0ms
    timingFunction: ease-out
  surface-enter:
    duration: 200ms
    delay: 0ms
    timingFunction: cubic-bezier(0.2, 0, 0, 1)
```

## Voice & Content Strategy

- **Tone of voice:** Clear, trustworthy, and direct. No marketing fluff or buzzwords.
- **Capitalisation:** Sentence case for helper text, validation errors, and checkboxes; Title Case for the application name and key action links (`Forgot Password?`, `Create Account`).
- **Error states:** State specifically what failed and how to fix it (e.g., "Please enter a valid username or email address.").

## Components

Component implementations live as individual HTML sticker sheet files in
`components/`. Each file contains the canonical, styled HTML components with
`<!-- COMPONENT: name -->` comment markers. Read each file before use.

- **Alert** → `@components/alert.html` — `alert-info`
- **Button** → `@components/button.html` — `button-primary`, `button-icon`, `button-with-icon`
- **Card** → `@components/card.html` — `card-elevated`, `card-action`, `card-interactive`, `card-interactive-2`
- **Checkbox** → `@components/checkbox.html` — `checkbox-standard`, `checkbox-group`
- **Input Field** → `@components/input-field.html` — `input-field-text`, `input-field-icon`
