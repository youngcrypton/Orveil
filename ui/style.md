# OreVeil Design Constitution (`ui/style.md`)

**Status:** Reconciled Brand & Design Constitution  
**Scope:** Canonical visual, typographic, colour, accessibility, and component-styling specification for the OreVeil frontend (`Vite + React + TypeScript + Tailwind CSS v4 + Shadcn UI`).  
**Target Product:** OreVeil — confidential Frequent Batch Auction (FBA) execution and post-quantum settlement infrastructure built for QoreChain Diana Testnet.

---

## 1. Purpose and Design Philosophy

OreVeil is protocol settlement infrastructure: its interface exists to make batch auction mechanics, cryptographic provenance, custody accounting, and independent receipt verification legible without visual noise or marketing exaggeration.

Core visual principles:
- **Metallic sophistication & deep violet character:** Grounded in the official OreVeil emblem (`assets/brand/oreveil-logo-only.jpg`) — a brushed metallic silver hexagonal shield with a luminous lavender 4-point star and translucent violet crystal ribbon over deep obsidian.
- **Precision over ornament:** Architectural hairline rules (`1px solid`), clear numerical hierarchy, and dark obsidian-pewter contrast keep tabular numbers and hex commitments immediately scannable.
- **Accurate protocol framing:** Describe OreVeil strictly as FBA execution and settlement infrastructure. Never overstate security guarantees, claim blanket MEV elimination, or present local simulations/previews as live QoreChain Diana state.
- **One primary typeface, one restrained accent:** `Inter` governs interface copy and structure; `JetBrains Mono` is restricted strictly to technical identifiers and numerical data; crystal violet (`#7C3AED`) paired with luminous star lavender (`#CDB8FD`) serves as the restrained accent system.

---

## 2. Official Brand Assets & Logo Usage (`assets/brand/`)

Only two official raster brand assets are retained in `assets/brand/`:
- **`assets/brand/oreveil-logo-only.jpg` (`1024×1024`)** — Official emblem for the Instrument Rail (`36px × 36px`), mobile/tablet header (`28px × 28px`), browser icon, and application loading screen.
- **`assets/brand/oreveil-banner.jpg` (`1376×768`)** — Widescreen presentation and documentation banner.

**Logo Usage Rules:**
- Render `oreveil-logo-only.jpg` via `/brand/oreveil-logo-only.jpg` with `object-contain` and subtle `6px` framing (`1px solid #2B2738`) so its near-black obsidian backdrop blends seamlessly into `#0D0A16` / `#080511`.
- Never stretch, recolour, add neon drop shadows, or recreate the shield + star + ribbon symbol in CSS.

---

## 3. Colour System & Provenance

Colours are separated into **Official Logo Sampled Colours** (representative pixel clusters from `assets/brand/oreveil-logo-only.jpg`, marked approximate due to brushed-metal lighting and crystal reflections) versus **UI Surface & Accessibility Tokens**.

### 3.1 Reconciled Surface, Metallic Silver & Violet Tokens

| Hex | Provenance | Token & Role |
|---|---|---|
| `#080511` | Obsidian canvas (bridges `#05030F` logo void and `#0A041E` radial halo) | `--bg-primary`: Open-canvas application background |
| `#0D0A16` | Adjusted dark obsidian UI token | `--bg-secondary`: Instrument Rail, mobile utility bar, inset lookup panel |
| `#120F1D` | Adjusted obsidian-pewter UI token | `--surface-main`: Table row hover, subtle data panels, dialog inset strips |
| `#181326` | Adjusted elevated obsidian UI token | `--surface-elevated`: Dialogs, mobile navigation drawer, active rail row |
| `#180A33` | **Sampled approximate** (`oreveil-logo-only.jpg` deep violet aura) | `--violet-deep`: Recessed cryptographic/selected band tint |
| `#F8FAFC` | Crisp specular white UI token | `--text-primary` / `--accent-foreground`: Headings, hero custody figures, primary button labels |
| `#E7E5EA` | **Sampled approximate** (`oreveil-logo-only.jpg` chrome specular rim) | `--text-secondary`: Standard body copy, hash values, secondary button text |
| `#A19EA7` | **Sampled approximate** (`oreveil-logo-only.jpg` brushed metallic silver) | `--text-muted`: Field labels, captions, table headers, secondary metadata |
| `#2B2738` | Neutral-metallic UI hairline (derived from `#5F5D65` over `#080511`) | `--border-subtle`: Non-essential `1px` architectural hairlines and row dividers |
| `#76737E` | WCAG-adjusted machined silver (lightened along `#5F5D65`→`#A19EA7` axis) | `--border-strong`: Interactive input borders, secondary button outlines, dialog borders |
| `#5F5D65` | **Sampled approximate** (`oreveil-logo-only.jpg` dark chrome bevel) | `--silver-edge`: Non-interactive metallic trim only (never text or inputs) |
| `#7C3AED` | Crystal violet ribbon core | `--accent-primary`: Primary CTA buttons, `2px` rail active bar, Sequencer Bond bar fill |
| `#6D28D9` | Deep crystal violet | `--accent-hover`: Primary button hover/pressed state |
| `#B28FD7` | **Sampled approximate** (`oreveil-logo-only.jpg` luminous lavender) | `--focus-ring`: Keyboard `:focus-visible` `2px` outline ring |
| `#CDB8FD` | **Sampled approximate** (`oreveil-logo-only.jpg` 4-point star halo) | `--accent-text`: Explorer links, active workspace index codes, accent pill text |
| `#ECDFFD` | **Sampled approximate** (`oreveil-logo-only.jpg` 4-point star core) | `--lavender-core`: Sparing high-luminance star/focus highlight |

### 3.2 Semantic Status Interface Tokens

| Hex | Provenance | Assigned Role |
|---|---|---|
| `#10B981` | Proposed UI token | `--status-success`: Verified / settled / live RPC dot indicator |
| `#34D399` | Proposed UI token | `--status-success-text`: Accessible success text inside tinted status badges |
| `#F59E0B` | Proposed UI token | `--status-warning`: Pending / local receipt / simulated preview indicator |
| `#FBBF24` | Proposed UI token | `--status-warning-text`: Accessible warning text inside tinted status badges |
| `#EF4444` | Proposed UI token | `--status-error`: Invalid / rejected / unavailable indicator |
| `#F87171` | Proposed UI token | `--status-error-text`: Accessible error text inside tinted status badges |

### 3.3 Metallic Border Contrast Rule (`#5F5D65` Rejected -> `#76737E` Adopted)

- Raw sampled dark chrome `#5F5D65` measures `2.91:1` on `#120F1D` and `2.79:1` on `#181326`, failing WCAG 1.4.11 (`>= 3.0:1` for UI boundaries). Therefore `--border-strong` uses `#76737E` (`3.90:1`–`4.35:1`), keeping `#5F5D65` strictly for decorative trim.
- Decorative hairline `--border-subtle` (`#2B2738`, `1.39:1` on `#080511`) is strictly for structural dividers and row separators, never interactive input outlines.

---

## 4. WCAG 2.1 Accessibility Verification Matrix

All ratios below are mathematically verified using WCAG 2.1 relative luminance:

| Foreground | Background | Ratio | Threshold | Result |
|---|---|---|---|---|
| `#F8FAFC` (`--text-primary`) | `#080511` (`--bg-primary`) | `19.30:1` | `>= 4.5:1` | PASS (AAA) |
| `#F8FAFC` (`--text-primary`) | `#120F1D` (`--surface-main`) | `18.05:1` | `>= 4.5:1` | PASS (AAA) |
| `#E7E5EA` (`--text-secondary`) | `#080511` (`--bg-primary`) | `16.15:1` | `>= 4.5:1` | PASS (AAA) |
| `#E7E5EA` (`--text-secondary`) | `#120F1D` (`--surface-main`) | `15.11:1` | `>= 4.5:1` | PASS (AAA) |
| `#A19EA7` (`--text-muted`) | `#080511` (`--bg-primary`) | `7.66:1` | `>= 4.5:1` | PASS (AAA) |
| `#A19EA7` (`--text-muted`) | `#120F1D` (`--surface-main`) | `7.16:1` | `>= 4.5:1` | PASS (AAA) |
| `#A19EA7` (`--text-muted`) | `#181326` (`--surface-elevated`) | `6.87:1` | `>= 4.5:1` | PASS (AA+) |
| `#76737E` (`--border-strong`) | `#120F1D` (`--surface-main`) | `4.07:1` | `>= 3.0:1` UI | PASS (1.4.11) |
| `#76737E` (`--border-strong`) | `#181326` (`--surface-elevated`) | `3.90:1` | `>= 3.0:1` UI | PASS (1.4.11) |
| `#B28FD7` (`--focus-ring`) | `#181326` (`--surface-elevated`) | `6.73:1` | `>= 3.0:1` UI | PASS (1.4.11) |
| `#CDB8FD` (`--accent-text`) | `#080511` (`--bg-primary`) | `11.41:1` | `>= 4.5:1` | PASS (AAA) |
| `#CDB8FD` (`--accent-text`) | `#22153C` (15% `#7C3AED` on `#120F1D`) | `9.57:1` | `>= 4.5:1` | PASS (AAA) |
| `#F8FAFC` (Button text) | `#7C3AED` / `#6D28D9` | `5.45:1` / `6.79:1` | `>= 4.5:1` | PASS (AA) |

---

## 5. Typography Rules

- **Primary UI Typeface:** `Inter` (`font-sans`, weights `400`, `500`, `600`) bundled via `@fontsource/inter`.
- **Technical-Data Exception:** `JetBrains Mono` (`font-mono`, weights `400`, `500`) bundled via `@fontsource/jetbrains-mono` strictly for hashes, EVM/Bech32 addresses, block heights, chain IDs, timestamps, wei/QOR values, and tabular numeric columns (`font-variant-numeric: tabular-nums`).
- **Banned Typographic Patterns:** No serif fonts, no third font family, no decorative metallic text gradients inside data tables or copy.

---

## 6. Layout Architecture, Hairlines & Radius

- **Shell:** Persistent `220px` desktop vertical Instrument Rail (`#0D0A16`, `border-r #2B2738`) + open-canvas workspace (`#080511`) divided by `1px solid #2B2738` architectural hairlines; `< 1024px` switches to a `48px` top bar and slide-over navigation drawer.
- **Border Radius:** `6px` (`rounded-md`) on buttons, inputs, badges; `8px` (`rounded-lg`) on inset panels and dialogs; `4px` on rail rows and allocation bar.
- **Elevation:** Flat obsidian-pewter hierarchy separated by luminance steps and `1px` rules — zero neon drop shadows, zero `backdrop-blur`, zero generic SaaS card grids.

---

## 7. CSS & Tailwind v4 Token Mapping (`:root`)

```css
:root {
  --background: #080511;
  --foreground: #F8FAFC;
  --card: #120F1D;
  --card-foreground: #F8FAFC;
  --popover: #181326;
  --popover-foreground: #F8FAFC;
  --primary: #7C3AED;
  --primary-foreground: #F8FAFC;
  --secondary: #0D0A16;
  --secondary-foreground: #E7E5EA;
  --muted: #0D0A16;
  --muted-foreground: #A19EA7;
  --accent: #181326;
  --accent-foreground: #F8FAFC;
  --destructive: #EF4444;
  --destructive-foreground: #F8FAFC;
  --border: #2B2738;
  --input: #76737E;
  --ring: #B28FD7;
  --radius: 0.5rem;
}
```

---

## 8. Component & Provenance Rules

- Reserve bordered `Badge` pills for high-signal verdicts (`Solvent`, `Finalized`, `0x0a02 Registered · PoP Parity`, `Offline Check`).
- Display data source provenance inline via `ProvenanceLine` (`DIANA RPC (UNPINNED LATEST)`, `DERIVED FROM LATEST RPC`, `LOCAL RECEIPT`, `UNAVAILABLE`).
- All semantic badges keep `#10B981`/`#34D399`, `#F59E0B`/`#FBBF24`, `#EF4444`/`#F87171`, and `#7C3AED`/`#CDB8FD`.

---

## 9. Explicit Banned List

- No generic 3-column/4-column card grids or hero CTA sections.
- No third font family beyond `Inter` and `JetBrains Mono`.
- No neon glows, `backdrop-blur`, animated gradient blobs, or competing teal/pink accents.
- Never present unpinned `latest` RPC reads, local stored receipt payloads, or sandbox previews as independent atomic on-chain proofs.

---

## 10. Information Architecture & Backend Endpoint Mapping

- `Overview`: `GET /api/health`, `GET /api/overview`
- `Batches & DA`: `GET /api/batches`
- `Receipt Verifier`: `GET /api/receipt/:batchId`, `POST /api/receipt/verify`
- `Watchtower`: `GET /api/watchtower`
- `Order Sandbox`: `POST /api/sandbox/seal-preview`, `POST /api/sandbox/clear-preview`

---

## 11. Build Safety & Legacy Preservation Rules

- **Preserve `ui/public/app.js`:** Never delete, overwrite, or modify `ui/public/app.js`.
- **Vite Safety:** `build.emptyOutDir` MUST stay `false`, with Vite assets isolated under `ui/public/react-assets/`.

---

## 12. Visual Self-Audit Checklist

1. `:root` tokens match Section 7 (`tokens.css` & `globals.css`).
2. `assets/brand/oreveil-logo-only.jpg` renders crisply without stretching or CSS recreation.
3. All interactive borders use `#76737E`, hairlines use `#2B2738`, focus rings use `#B28FD7`, muted silver text uses `#A19EA7`.
4. `ui/public/app.js` remains intact on disk.
