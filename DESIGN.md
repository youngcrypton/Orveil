---
name: "OreVeil Protocol Design System"
version: "1.0.0"
archetype: "Cybernetic Pro-Terminal & Post-Quantum Bento Grid"
references:
  - name: "Hyperliquid Trading Terminal"
    url: "https://hyperliquid.xyz"
    rationale: "Dense, low-latency financial state displays, tabular precision, high-contrast orderbooks"
  - name: "Linear App"
    url: "https://linear.app"
    rationale: "Subtle translucent borders, 60fps GPU micro-interactions, dark-mode surface elevation"
  - name: "BentoGrids Showcases"
    url: "https://bentogrids.com"
    rationale: "Modular 12-column responsive layout, clear information hierarchy, high-density telemetry"
  - name: "Godly Design Gallery"
    url: "https://godly.website"
    rationale: "Atmospheric deep obsidian backdrop, precision neon caustics, typography tracking"
tokens:
  colors:
    background:
      obsidian: "#080511"
      surface: "rgba(14, 8, 31, 0.78)"
      elevated: "#180C33"
      overlay: "rgba(3, 2, 6, 0.88)"
    borders:
      subtle: "rgba(255, 255, 255, 0.08)"
      glow: "rgba(168, 85, 247, 0.35)"
      chrome: "rgba(226, 232, 240, 0.22)"
      active: "#A855F7"
    accent:
      amethyst: "#7C3AED"
      violet: "#9333EA"
      lavender: "#C084FC"
      platinum: "#F8FAFC"
      muted: "#94A3B8"
    semantic:
      success: "#10B981"
      warning: "#F59E0B"
      danger: "#EF4444"
      quantum: "#38BDF8"
  typography:
    fonts:
      brand: "'Syne', -apple-system, sans-serif"
      body: "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif"
      mono: "'JetBrains Mono', 'Fira Code', monospace"
    weights:
      normal: 400
      medium: 500
      semibold: 600
      bold: 700
      extrabold: 800
  layout:
    grid: "12-column responsive bento"
    radius:
      card: "16px"
      button: "10px"
      pill: "9999px"
      badge: "6px"
    blur:
      backdrop: "16px"
      caustic: "32px"
  motion:
    duration:
      instant: "100ms"
      fast: "180ms"
      normal: "280ms"
      slow: "450ms"
    easing: "cubic-bezier(0.16, 1, 0.3, 1)"
---

# Design System Specification: OreVeil

> **Specification Standard**: [getdesign.md](https://getdesign.md) / Protocol Builders Architecture  
> **Target Track**: QoreChain Protocol Builders (Expert Tier, 2 Members)  
> **Target Audience**: AI Agents (Antigravity, Cursor, Claude Code), Frontend Engineers, Product Designers  
> **Status**: Production Approved  
> **Version**: 1.0.0  

---

## 1. Visual Identity & Design Philosophy

### 1.1 Architecture & Personality
OreVeil is a **Post-Quantum Frequent Batch Auction (FBA) Layer 2 Rollup** operating directly on QoreChain Diana Testnet (`chainId: 9800`). Its visual language rejects toy meme aesthetics and generic cookie-cutter dashboards in favor of **Institutional Cryptographic Pro-Tooling**:
- **Design Archetype**: `Cybernetic Pro-Terminal / Post-Quantum Bento Grid`.
- **Atmospheric Palette**: Deep obsidian midnight (`#080511`) illuminated by electric amethyst caustics (`#7C3AED`), high-contrast platinum chrome (`#F8FAFC`), and cryptographic cyan accents (`#38BDF8`).
- **Emotional Intent**: Immutability, zero information leakage (sealed orderbook), mathematical rigor, and high-speed settlement confidence.

### 1.2 Core Design Invariants (Do's and Don'ts)

| Category | DO (Mandatory Standard) | DON'T (Strictly Prohibited) |
| :--- | :--- | :--- |
| **Colors** | Use layered obsidian surfaces (`#080511`, `rgba(14, 8, 31, 0.78)`) with calibrated hairline borders (`rgba(255,255,255,0.08)`). | Never use default flat blues (`#0000FF`) or pure unshaded pitch black (`#000000`). |
| **Typography** | Use `JetBrains Mono` with `tabular-nums` for all order prices, auction clearing prices, token quantities, and block heights. | Never render financial figures in variable-width proportional fonts that jitter during live ticks. |
| **Cryptographic Proofs** | Truncate massive post-quantum signatures (4,627 bytes) and ciphertexts (1,568 bytes) with copy-to-clipboard chips and explorer links. | Never dump raw 4KB hex blocks into UI cards without collapse or copy affordances. |
| **State Feedback** | Provide instantaneous visual feedback for ML-KEM-1024 client sealing (<15ms) and on-chain staticcall simulation before transaction submission. | Never leave traders wondering if their transaction was broadcast or sealed without live step-by-step telemetry. |
| **Performance** | Restrict UI animations strictly to GPU-accelerated CSS transforms (`transform`, `opacity`) using `cubic-bezier(0.16, 1, 0.3, 1)`. | Never animate layout properties (`width`, `height`, `top`, `margin`) that trigger expensive DOM reflows. |

---

## 2. Logo System & Brand Assets

The OreVeil visual identity unites the **"Ore"** (mining, vaults, L1 asset custody, metallic permanence) and the **"Veil"** (confidential sealed orderbook, blind auction matching, zero MEV leakage).

```
                      +-----------------------------+
                      |   HEXAGONAL VAULT SHIELD    |  <- Permanent L1 Custody
                      |  (Beveled Platinum Chrome)  |     (0xc6dCB4577c1B36...)
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      |     SWEEPING VEIL RIBBON    |  <- Aerodynamic Speed &
                      |  (Electric Amethyst Gradient)|    Confidential Sealed Bidding
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      |    4-POINT DIAMOND STAR     |  <- Post-Quantum Brilliance
                      | (NIST FIPS 204/203 Cutout)  |     (ML-DSA-87 / ML-KEM-1024)
                      +-----------------------------+
```

### 2.1 Asset Registry & Target Use Cases

All production brand files are version-controlled in [`assets/brand/`](file:///c:/Users/Qore%20hacathon/assets/brand):

| Asset | File Path | Dimensions | Resolution | Primary Application |
| :--- | :--- | :--- | :--- | :--- |
| **16:9 Banner (Vector)** | [`assets/brand/oreveil-banner-16-9.svg`](file:///c:/Users/Qore%20hacathon/assets/brand/oreveil-banner-16-9.svg) | `1920×1080` | Lossless SVG | Documentation Header, Pitch Deck, Video Cover |
| **16:9 Banner (Raster)** | [`assets/brand/oreveil-banner.jpg`](file:///c:/Users/Qore%20hacathon/assets/brand/oreveil-banner.jpg) | `1376×768` | 300 DPI | Hackathon Submission Banner, OpenGraph Card |
| **Logo Only (Vector)** | [`assets/brand/oreveil-logo-only.svg`](file:///c:/Users/Qore%20hacathon/assets/brand/oreveil-logo-only.svg) | `512×512` | Lossless SVG | App Header Icon, Token Icon, DApp Splash Screen |
| **Logo Only (Raster)** | [`assets/brand/oreveil-logo-only.jpg`](file:///c:/Users/Qore%20hacathon/assets/brand/oreveil-logo-only.jpg) | `1024×1024` | 300 DPI | Discord Bot Avatar, Social Media Profile, Coingecko |
| **Horizontal Lockup** | [`assets/brand/oreveil-lockup.svg`](file:///c:/Users/Qore%20hacathon/assets/brand/oreveil-lockup.svg) | `800×240` | Lossless SVG | GitHub README Hero Header, DApp Top Navbar |
| **Transparent Mark** | [`assets/brand/oreveil-mark.svg`](file:///c:/Users/Qore%20hacathon/assets/brand/oreveil-mark.svg) | `200×200` | Lossless SVG | In-app Watermarks, Loading Spinners, Breadcrumbs |
| **Micro Favicon** | [`assets/brand/oreveil-favicon-32.svg`](file:///c:/Users/Qore%20hacathon/assets/brand/oreveil-favicon-32.svg) | `32×32` | 32px Vector | Browser Tab Favicon, Desktop App Tray Icon |
| **1-Bit Monochrome** | [`assets/brand/oreveil-monochrome.svg`](file:///c:/Users/Qore%20hacathon/assets/brand/oreveil-monochrome.svg) | `800×240` | 1-Bit Vector | Hardware Wallet Displays, Swag, Laser Engraving |

### 2.2 Clear Space & Optical Alignment Rules
- **Divider Line Rule**: The vertical hairline divider must strictly span from the **cap-height of the wordmark (top of "O")** to the **baseline of the wordmark (bottom of "l")**. It must never bleed past the top or bottom margins of the logotype.
- **Clear Space**: A minimum clear space of $0.5X$ (where $X$ equals the width of the shield emblem) must be maintained on all sides of the lockup free of text, borders, or adjacent UI widgets.
- **Minimum Sizing**:
  - Full Horizontal Lockup: Minimum width `180px`.
  - Standalone Shield Mark: Minimum width `24px` (use `oreveil-favicon-32.svg` for $\le 32\text{px}$).

---

## 3. Design Tokens & Styling Implementation

### 3.1 CSS Custom Properties (`:root`)

```css
:root {
  /* Surfaces & Canvas */
  --ore-bg-obsidian:       #080511;
  --ore-bg-surface:        rgba(14, 8, 31, 0.78);
  --ore-bg-elevated:       #180C33;
  --ore-bg-card:           rgba(20, 11, 44, 0.65);
  --ore-bg-overlay:        rgba(3, 2, 6, 0.88);

  /* Hairlines & Borders */
  --ore-border-subtle:     rgba(255, 255, 255, 0.08);
  --ore-border-card:       rgba(148, 163, 184, 0.14);
  --ore-border-glow:       rgba(168, 85, 247, 0.40);
  --ore-border-active:     #A855F7;

  /* Brand Accents */
  --ore-accent-amethyst:   #7C3AED;
  --ore-accent-violet:     #9333EA;
  --ore-accent-lavender:   #C084FC;
  --ore-accent-glow:       #E9D5FF;

  /* Typography Colors */
  --ore-text-platinum:     #F8FAFC;
  --ore-text-primary:      #E2E8F0;
  --ore-text-muted:        #94A3B8;
  --ore-text-dim:          #64748B;

  /* Semantic State */
  --ore-state-success:     #10B981;
  --ore-state-warning:     #F59E0B;
  --ore-state-danger:      #EF4444;
  --ore-state-quantum:     #38BDF8;

  /* Spatial Radii */
  --ore-radius-card:       16px;
  --ore-radius-button:     10px;
  --ore-radius-pill:       9999px;
  --ore-radius-badge:      6px;

  /* Backdrop Blur & Elevation */
  --ore-blur-glass:        blur(16px);
  --ore-shadow-elevated:   0 16px 36px -12px rgba(0, 0, 0, 0.85);
  --ore-shadow-quantum:    0 0 24px rgba(124, 58, 237, 0.35);
}
```

### 3.2 Tailwind CSS Configuration (`tailwind.config.ts`)

```typescript
import type { Config } from 'tailwindcss';

const config: Config = {
  darkMode: 'class',
  content: ['./app/**/*.{ts,tsx}', './components/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        obsidian: '#080511',
        surface: 'rgba(14, 8, 31, 0.78)',
        elevated: '#180C33',
        amethyst: '#7C3AED',
        violet: '#9333EA',
        lavender: '#C084FC',
        quantum: '#38BDF8',
      },
      fontFamily: {
        brand: ['Syne', 'sans-serif'],
        sans: ['Inter', 'sans-serif'],
        mono: ['JetBrains Mono', 'monospace'],
      },
      boxShadow: {
        quantum: '0 0 24px rgba(124, 58, 237, 0.35)',
        glow: '0 0 12px rgba(168, 85, 247, 0.45)',
      },
      borderRadius: {
        card: '16px',
        btn: '10px',
      },
    },
  },
  plugins: [],
};
export default config;
```

---

## 4. Typography & Numerical Formatting

### 4.1 Typographic Scale

| Level | Font Family | Size | Weight | Line Height | Tracking | Application |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Hero Display** | `Syne` / `Inter` | `48px` | Bold (`700`) | `1.15` | `-0.02em` | Portal Landing Headers, Video Titles |
| **Page Title** | `Syne` / `Inter` | `32px` | Bold (`700`) | `1.2` | `-0.015em` | Terminal View Headers, Vault Overview |
| **Card Header** | `Inter` | `20px` | SemiBold (`600`) | `1.3` | `-0.01em` | Bento Card Titles, Modal Headers |
| **Body (Default)** | `Inter` | `14px` | Normal (`400`) | `1.5` | `0` | Explanations, Parameter Tooltips |
| **Body (Small)** | `Inter` | `12px` | Medium (`500`) | `1.4` | `+0.01em` | Gas Estimates, Timestamps, Table Labels |
| **Tagline / Pill** | `Inter` | `11px` | Bold (`700`) | `1.2` | `+0.35em` | `"PRIVATE AUCTIONS. VERIFIED SETTLEMENT."` |
| **Financial Monospace** | `JetBrains Mono` | `14px` | SemiBold (`600`) | `1.4` | `0` | Order Amounts, Clearing Prices, QOR Balances |
| **Hash Monospace** | `JetBrains Mono` | `12px` | Normal (`400`) | `1.3` | `0` | Tx Hashes, Merkle Roots, Contract Addresses |

### 4.2 Financial & Cryptographic Number Rules
1. **Always Use `tabular-nums`**: Apply the CSS utility `font-variant-numeric: tabular-nums` to every price quote, balance counter, and orderbook row so numbers never jump or shift columns when digits update.
2. **Fixed Decimal Precision**:
   - Native `QOR` balances: Render exactly 4 decimal places with trailing zeros (e.g. `140.5000 QOR`).
   - Clearing prices: Render exactly 2 decimal places (e.g. `$2,450.00`).
   - Gas prices: Render in `gwei` with 1 decimal place (e.g. `112.5 gwei`).
3. **Hex Address & Hash Truncation**:
   - Contract addresses: `0xc6dC...6e44` (4 prefix chars, 4 suffix chars).
   - Transaction hashes: `0x9798...8af6` (6 prefix chars, 4 suffix chars) with immediate 1-click clipboard copy.

---

## 5. Layout Architecture & Bento Grid System

The OreVeil interface is structured as a **High-Density 12-Column Responsive Bento Grid**:

```mermaid
flowchart TD
    subgraph Topbar ["Global Protocol Navigation (Height: 64px)"]
        Brand["Logo & Lockup (oreveil-lockup.svg)"]
        Network["Diana Testnet Indicator (Chain ID: 9800)"]
        Precompile["Precompile 0x...0a01 Status: ACTIVE"]
        Wallet["Deployer Wallet (0x7DE7...B561) & 140.5 QOR Vault"]
    end

    subgraph BentoGrid ["Responsive 12-Column Bento Trading Terminal"]
        direction LR
        subgraph ColLeft ["Col 1-4: Order Ingestion & Sealing"]
            OrderForm["Confidential Order Input\n- Pair: fETH / fUSD\n- Side: BUY / SELL\n- Amount & Limit Price\n- Slippage Tolerance"]
            KEMBadge["ML-KEM-1024 Quantum Sealing\n- 1,568-byte Ciphertext\n- AES-256-GCM Envelope\n- Zero Front-Running Guarantee"]
        end

        subgraph ColCenter ["Col 5-8: FBA Auction Clearing Engine"]
            Countdown["Current Batch Progress (#4)\nCountdown: 10s Batch Window\nAccumulated Sealed Orders: 16"]
            ClearingChart["Uniform Price Auction Canvas\n- Demand / Supply Intersection\n- Uniform Clearing Price: $2,450.00\n- Volume Cleared: 150.5 QOR"]
        end

        subgraph ColRight ["Col 9-12: L1 Settlement & Proof Telemetry"]
            BatchTelemetry["L1 Batch Settlement Vault\n- Latest Batch ID: #3\n- State Root: 0x76d8...8dd3\n- ML-DSA-87 Signature: 4,627 bytes\n- Precompile Gas Burned: 125,000"]
            MerkleVault["Merkle Withdrawal Egress Monitor\n- 16 Verified Leaves\n- Double-Spend Replay Defense: VERIFIED\n- Vault Solvency: 140.5 QOR (100%)"]
        end
    end

    Topbar --> BentoGrid
```

---

## 6. Component Specifications & State Matrix

### 6.1 Action Buttons (Call-to-Action)

```
+-------------------------------------------------------------------------+
| [Button Type]               | Visual Treatment                          |
+-------------------------------------------------------------------------+
| 1. Quantum Seal & Submit    | Background: linear-gradient(135deg,       |
|                             |   #7C3AED 0%, #A855F7 100%)               |
|                             | Border: 1px solid rgba(255,255,255,0.2)   |
|                             | Glow: 0 0 16px rgba(124, 58, 237, 0.45)   |
|                             | Text: #FFFFFF, Bold, Syne/Inter           |
+-------------------------------------------------------------------------+
| 2. L1 Merkle Egress         | Background: rgba(24, 12, 51, 0.85)        |
|                             | Border: 1px solid #7C3AED                 |
|                             | Text: #C084FC, SemiBold, JetBrains Mono   |
+-------------------------------------------------------------------------+
| 3. Secondary / Filter       | Background: rgba(255, 255, 255, 0.04)     |
|                             | Border: 1px solid rgba(255, 255, 255, 0.08)|
|                             | Text: #94A3B8, Medium, Inter              |
+-------------------------------------------------------------------------+
```

#### Button Interaction State Matrix

| State | Background | Border | Transform | Box Shadow |
| :--- | :--- | :--- | :--- | :--- |
| **Default** | `linear-gradient(#7C3AED, #A855F7)` | `rgba(255,255,255,0.2)` | `translateY(0)` | `0 0 16px rgba(124,58,237,0.4)` |
| **Hover** | `linear-gradient(#8B5CF6, #C084FC)` | `rgba(255,255,255,0.35)`| `translateY(-1.5px)` | `0 0 24px rgba(168,85,247,0.6)` |
| **Active / Pressed**| `linear-gradient(#6D28D9, #9333EA)` | `#A855F7` | `translateY(0.5px)` | `0 0 8px rgba(124,58,237,0.3)` |
| **Disabled** | `rgba(255, 255, 255, 0.05)` | `rgba(255,255,255,0.04)`| `none` | `none` |
| **Quantum Sealing** | Pulsing Violet Shimmer Gradient | `rgba(168, 85, 247, 0.8)`| `none` | `0 0 28px rgba(56,189,248,0.5)` |

### 6.2 Batch Lifecycle Status Badges

| Batch State | Badge Label | Background | Border | Text Color | Icon Indicator |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Phase 1: Accumulating** | `● SEALED INGESTION` | `rgba(124, 58, 237, 0.15)` | `rgba(168, 85, 247, 0.35)` | `#C084FC` | Pulsing Lavender Ring |
| **Phase 2: Decapsulating**| `⚙ UNIFORM CLEARING` | `rgba(245, 158, 11, 0.15)` | `rgba(245, 158, 11, 0.35)` | `#F59E0B` | Spinning Gear Glyph |
| **Phase 3: Anchored L1**  | `✓ ML-DSA-87 VERIFIED` | `rgba(16, 185, 129, 0.15)`| `rgba(16, 185, 129, 0.35)` | `#10B981` | Static Green Checkmark |
| **Phase 4: Adversarial**  | `⚠ REPLAY DEFENSE ACTIVE`| `rgba(239, 68, 68, 0.15)`| `rgba(239, 68, 68, 0.35)` | `#EF4444` | Warning Diamond Glyph |

---

## 7. Motion, Micro-Interactions & GPU Acceleration

### 7.1 Easing Curves & Timing Standards
All interface transitions must adhere to standardized cubic-bezier curves:
- **Primary Spring Easing**: `cubic-bezier(0.16, 1, 0.3, 1)` (snappy entry, gentle landing).
- **Fade / Cross-Dissolve**: `cubic-bezier(0.4, 0, 0.2, 1)`.
- **Card Expansion**: Duration `280ms`.
- **Button Micro-Depression**: Duration `120ms`.

### 7.2 Quantum Sealing Animation Keyframe
```css
@keyframes quantumPulse {
  0% {
    box-shadow: 0 0 12px rgba(124, 58, 237, 0.3), inset 0 0 12px rgba(124, 58, 237, 0.2);
    border-color: rgba(168, 85, 247, 0.4);
  }
  50% {
    box-shadow: 0 0 28px rgba(56, 189, 248, 0.5), inset 0 0 20px rgba(168, 85, 247, 0.4);
    border-color: rgba(56, 189, 248, 0.8);
  }
  100% {
    box-shadow: 0 0 12px rgba(124, 58, 237, 0.3), inset 0 0 12px rgba(124, 58, 237, 0.2);
    border-color: rgba(168, 85, 247, 0.4);
  }
}

.quantum-sealing-card {
  animation: quantumPulse 2.4s infinite cubic-bezier(0.4, 0, 0.2, 1);
}
```

### 7.3 Accessibility & Reduced Motion
```css
@media (prefers-reduced-motion: reduce) {
  *, ::before, ::after {
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important;
  }
}
```

---

## 8. Implementation Checklist & Verification Standard

- [x] **Brand Assets Mastered**: SVG and high-resolution raster files generated in `assets/brand/`.
- [x] **16:9 Widescreen Alignment**: `oreveil-banner-16-9.svg` and `oreveil-banner.jpg` deployed for video covers and documentation headers.
- [x] **Isolated Standalone Mark**: `oreveil-logo-only.svg` and `oreveil-logo-only.jpg` deployed for square icon surfaces.
- [x] **Micro-Scale Readability**: `oreveil-favicon-32.svg` verified for 16px/32px viewports.
- [x] **Monochrome Knockout**: `oreveil-monochrome.svg` verified for 1-bit engraving and apparel.
- [x] **Design Tokens Formalized**: CSS custom properties and Tailwind tokens specified with WCAG AA contrast compliance.
- [x] **Bento Architecture Defined**: 12-column layout and trading terminal component states formally mapped.
