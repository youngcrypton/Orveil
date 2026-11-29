# OreVeil

> **Post-Quantum Frequent Batch Auction (FBA) Rollup on QoreChain**

[![Built on QoreChain](https://build.qorechain.io/badge/oreveil.svg)](https://build.qorechain.io/p/oreveil)
[![Diana Testnet](https://img.shields.io/badge/Network-QoreChain%20Diana%20Testnet%20(9800)-00ff88?style=for-the-badge&logo=blockchain&logoColor=white)](https://explore.qore.network)
[![Tests Passing](https://img.shields.io/badge/npm%20test-432%20Passing%20(23%20Suites)-brightgreen?style=for-the-badge)](https://github.com/youngcrypton/Orveil)
[![NIST FIPS 204](https://img.shields.io/badge/Signatures-NIST%20FIPS%20204%20(ML--DSA--87)-blue?style=for-the-badge)](https://csrc.nist.gov/pubs/fips/204/final)
[![NIST FIPS 203](https://img.shields.io/badge/Encryption-NIST%20FIPS%20203%20(ML--KEM--1024)-purple?style=for-the-badge)](https://csrc.nist.gov/pubs/fips/203/final)
[![MCP Integrated](https://img.shields.io/badge/AI--Native-Model%20Context%20Protocol%20(MCP)-orange?style=for-the-badge)](mcp/oreveil-server.ts)

OreVeil is a post-quantum Frequent Batch Auction (FBA) execution and settlement rollup built on **QoreChain Diana Testnet (`chainId: 9800`)**. Orders are sealed client-side with NIST FIPS 203 (**ML-KEM-1024** + **AES-256-GCM**), cleared off-chain at a uniform clearing price ($p^*$), published as canonical Layer 1 Data Availability calldata, anchored on-chain using NIST FIPS 204 (**ML-DSA-87**) signatures verified by QoreChain's native EVM precompile `0x...0a01`, audited independently by an autonomous CometBFT + MPT + SQLite Watchtower, and exited permissionlessly via 7-field Merkle withdrawal proofs after a mandatory `600s` challenge window.

> **Cryptographic Architecture (3-Algorithm Separation):** On-chain batch settlement (`settleBatch`) and QoreChain authorization windows require **ML-DSA-87** (NIST FIPS 204, `0x...0a01`); confidential order sealing uses **ML-KEM-1024 + AES-256-GCM** (NIST FIPS 203); L2 trader/account order authentication supports **ML-DSA-44** (`qledger-v1` profile via `signOrderMLDSA44` / `requirePqOrderAuth=true`), **ML-DSA-87** (`signOrderMLDSA`), and backward-compatible **EIP-712 ECDSA**.

> **Path B Custom EVM Architecture Note:** OreVeil intentionally retains its live custom EVM settlement contract (`OreVeilSettler` V2 at `0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0`) rather than migrating to native Cosmos `x/rdk`. Accordingly, V2 uses its locked testnet parameters (`10.0 QOR` slashable sequencer bond, `600s` fraud challenge window, `3,600s` liveness timeout) rather than native `x/rdk` defaults (`10,000 QOR` rollup stake, `1,000 QOR` bond, `3,600s` challenge window).

---

## Protocol Builders Track — Main Requirements Verification Matrix

| Main Requirement | Implementation Source | Live Diana Proof / Artifact | Zero-Key Verification Command |
| :--- | :--- | :--- | :--- |
| **1. ML-DSA-signed batches** | [`sequencer/batchSequencer.ts`](sequencer/batchSequencer.ts)<br>[`contracts/OreVeilSettler.sol`](contracts/OreVeilSettler.sol) (`0x...0a01` & `0x...0a02`) | V2 Batch `#1` (`4,627`B ML-DSA-87 sig, `#10862739`): [`0x5b691f9e...`](https://explore.qore.network/tx/0x5b691f9e7bd802318b4abc22e5dcfe7a0407bb1986670b699be2be4e1c9a074b) | `npm run verify:v2` |
| **2. Withdrawal** | [`contracts/OreVeilSettler.sol`](contracts/OreVeilSettler.sol) (`executeWithdrawal`)<br>[`scripts/lib/withdrawalTreePipeline.ts`](scripts/lib/withdrawalTreePipeline.ts) | V2 7-Field Merkle Withdrawal (`0.01 QOR`, `#10863245`): [`0x142b21df...`](https://explore.qore.network/tx/0x142b21df215894bbd0e6cb53fa3543e1c537407bef8e9b933b7695464b5b1bdc) + [`deployments/v2-batch1-withdrawal.json`](deployments/v2-batch1-withdrawal.json) | `npm run verify:receipt` |
| **3. Verified settlement receipt** | [`scripts/lib/settlementReceipt.ts`](scripts/lib/settlementReceipt.ts)<br>[`scripts/verify-settlement-receipt.ts`](scripts/verify-settlement-receipt.ts) | [`deployments/receipt-v2-batch1.json`](deployments/receipt-v2-batch1.json) (`4/4` offline + `9/9` live Diana L1 checks) | `npm run verify:receipt:offline`<br>`npm run verify:receipt` |
| **4. Watchtower** | [`watchtower/watcher.ts`](watchtower/watcher.ts)<br>[`watchtower/autoChallenger.ts`](watchtower/autoChallenger.ts) | CometBFT + MPT + SQLite live audit (`#10862490..#10863250`): `HEALTHY_AND_VERIFIED` (`0` divergence) + [`deployments/comet-checkpoint.json`](deployments/comet-checkpoint.json) | `npm run watchtower:once` |
| **5. ML-KEM data protection** | [`client/orderClient.ts`](client/orderClient.ts) (ML-KEM-1024 + AES-256-GCM + dual-source `VerifiedKemContext`) | Cosmos ML-KEM-1024 (`1,568`B) Registration (`#10372805`): [`767C5941...`](https://explore.qore.network/tx/767C59413D80DA843CC11C2D81164267E0993625B93E70EAFF7D8BA21A4961B5) | `npx hardhat test test/unit/OrderSealing.test.ts test/unit/KemRegistryVerification.test.ts` |
| **6. Threat model** | [`THREAT_MODEL.md`](THREAT_MODEL.md)<br>[`cbom.json`](cbom.json) (CycloneDX 1.6 via `@qorechain/qorescan`) | Formal Shor's algorithm, precompile return-length, MEV, 7-field replay, Watchtower & QoreX 1.2.5 analysis | `npm run audit:cbom` |

---

## Verified Diana Testnet Evidence Ledger (`OreVeilSettler` V2 — Active)

Active V2 Contract: [`0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0`](https://explore.qore.network/address/0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0) (`deployments/diana-v2.json`, verified `9/9 [PASSED]` via `scripts/verify-settler-v2.ts`).

| Operation | Target / Details | Diana Block | Mined Transaction Receipt |
| :--- | :--- | :---: | :--- |
| **V2 Settler Deployment** | `0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0` | `#10845301` | [`0x0aaccde6140f23f4004b518cd5a78df087859b96d84af3886dd9027ff7d3e45f`](https://explore.qore.network/tx/0x0aaccde6140f23f4004b518cd5a78df087859b96d84af3886dd9027ff7d3e45f) |
| **Scoped EVM Window** | V2-only `allowedTargets`, `nativeOnly: false` | `#10848748` | [`790583A8FC691F450295D21DCE27A6965A87CF5DB5539556A602C6635106AA17`](https://explore.qore.network/tx/790583A8FC691F450295D21DCE27A6965A87CF5DB5539556A602C6635106AA17) |
| **V2 Timing Parameters** | `challengeWindow = 600s`, `livenessTimeout = 3600s` | `#10849471` | [`0x96cd75500fb0b0c7d56b606f7f8f91e19b42977ce4a8b42524578c2849c4c094`](https://explore.qore.network/tx/0x96cd75500fb0b0c7d56b606f7f8f91e19b42977ce4a8b42524578c2849c4c094) |
| **V2 Trusted Fee Vault** | `0x7DE7d6CC73002f44A76334392555C9A4dDc0B561` | `#10849473` | [`0xc152b5d21d57b1e03751e3eb2c18006b9694efabaa267eab479b4e779fa0a68a`](https://explore.qore.network/tx/0xc152b5d21d57b1e03751e3eb2c18006b9694efabaa267eab479b4e779fa0a68a) |
| **V2 Sequencer Registration** | `10.0 QOR` bond + `0x...0a02` PQC parity | `#10849785` | [`0xd8f6822619f528c2de0d7b721f94b1c7f343dde3d311c4cf272422eea7c9dc92`](https://explore.qore.network/tx/0xd8f6822619f528c2de0d7b721f94b1c7f343dde3d311c4cf272422eea7c9dc92) |
| **V2 Live Deposit #1** | `depositNative()` (`0.02 QOR` L1 custody) | `#10862493` | [`0x9e07a7b75ac81386ff1a28fc960f8c71ae981462395765afe5c22846cdada7d9`](https://explore.qore.network/tx/0x9e07a7b75ac81386ff1a28fc960f8c71ae981462395765afe5c22846cdada7d9) |
| **V2 Live Batch #1 Settlement** | `settleBatch()` (`4,627`B ML-DSA-87 via `0x...0a01`, `143`B DA) | `#10862739` | [`0x5b691f9e7bd802318b4abc22e5dcfe7a0407bb1986670b699be2be4e1c9a074b`](https://explore.qore.network/tx/0x5b691f9e7bd802318b4abc22e5dcfe7a0407bb1986670b699be2be4e1c9a074b) |
| **V2 Live Merkle Withdrawal** | `executeWithdrawal()` (`0.01 QOR`, `720s >= 600s` wait, 7-field leaf) | `#10863245` | [`0x142b21df215894bbd0e6cb53fa3543e1c537407bef8e9b933b7695464b5b1bdc`](https://explore.qore.network/tx/0x142b21df215894bbd0e6cb53fa3543e1c537407bef8e9b933b7695464b5b1bdc) |
| **Live Watchtower Audit** | CometBFT + MPT + SQLite (`#10862490..#10863250`) | `#10863250` | `HEALTHY_AND_VERIFIED` (`1` deposit, `1` batch, `1` withdrawal, `0` divergence) |
| **Sequencer KEM Registration** | ML-KEM-1024 Public Key (`1,568` B) on Cosmos | `#10372805` | [`767C59413D80DA843CC11C2D81164267E0993625B93E70EAFF7D8BA21A4961B5`](https://explore.qore.network/tx/767C59413D80DA843CC11C2D81164267E0993625B93E70EAFF7D8BA21A4961B5) |

*Archived V1 historical receipts (`0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44`) and full V2 fee/gas/event breakdowns are documented in [`EVIDENCE.md`](EVIDENCE.md).*

---

## Core Architecture & Sequence Flow

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                            OreVeil Rollup Architecture                      │
│                                                                             │
│  1. CLIENT ORDER SEALING (NIST FIPS 203 / ML-KEM-1024)                      │
│  ┌───────────────────────┐                                                  │
│  │ Trader Client         │ ── Sealed Order Envelope ──────────────────────┐ │
│  │ (orderClient.ts)      │    • 1,568-byte Kyber Ciphertext               │ │
│  │ • Encapsulates Secret │    • AES-256-GCM Payload with AAD              │ │
│  └───────────────────────┘                                                │ │
│                                                                           │ │
│  2. DISCRETE-TIME FREQUENT BATCH AUCTION (5-SECOND EPOCHS)                ▼ │
│  ┌────────────────────────────────────────────────────────────────────────┐ │
│  │ Off-Chain FBA Sequencer (matchingEngine.ts & batchSequencer.ts)        │ │
│  │ • Collects sealed orders during 5s epoch (Zero Mempool Visibility)    │ │
│  │ • Decapsulates shared secrets simultaneously at epoch close            │ │
│  │ • Computes single Uniform Clearing Price (p*) maximizing volume        │ │
│  │ • Generates Sparse Merkle State Root & Withdrawal Root                 │ │
│  │ • Signs batch commitment with NIST FIPS 204 (ML-DSA-87, 4,627 bytes)   │ │
│  └───────────────────────────────────┬────────────────────────────────────┘ │
│                                      │                                      │
│  3. ON-CHAIN QUANTUM SETTLEMENT      │ settleBatch(...) Calldata            │
│  ┌───────────────────────────────────▼────────────────────────────────────┐ │
│  │ QoreChain Diana L1 Vault (OreVeilSettler.sol at 0x20451C81...)         │ │
│  │ • Enforces Monotonic Sequence: batchId == latestBatchId + 1            │ │
│  │ • Calls Native Precompile: 0x0000000000000000000000000000000000000a01   │ │
│  │ • Validates 4,627-byte Dilithium-5 Signature in Consensus              │ │
│  │ • Commits newStateRoot & withdrawalRoot; Emits BatchSettled Event      │ │
│  └───────────────────────────────────┬────────────────────────────────────┘ │
│                                      │                                      │
│  4. TRUSTLESS EGRESS & AUDITING      ▼                                      │
│  ┌────────────────────────────────────────────────────────────────────────┐ │
│  │ • User Merkle Withdrawal: executeWithdrawal(...) with 7-Field V2 Proof │ │
│  │ • Autonomous Watchtower: watchtower/watcher.ts audits L1 & flags fraud │ │
│  └────────────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Trust Model & Sequencer Boundary
1. **Public Mempool Confidentiality**: Orders are encrypted client-side using ML-KEM-1024 against the sequencer's registered public key. External searchers, validators, and MEV bots have zero visibility into trade direction, volume, or limit prices while orders are in flight.
2. **Discrete Clearing vs. Continuous Front-Running**: The sequencer decapsulates envelopes at the discrete 5-second boundary. Every fill inside the epoch clears at the exact same Uniform Clearing Price ($p^*$). Priority gas auctions (PGA) and intra-batch sandwich attacks are mathematically impossible.
3. **Censorship & Withholding Immunity**: If the sequencer halts or censors, users can unilaterally exit escrowed funds directly on Diana Layer 1 using `executeWithdrawal(...)` with historical batch Merkle proofs. Zero sequencer cooperation is required. *(See [`THREAT_MODEL.md`](THREAT_MODEL.md) §5 for mathematical proof).*

---

## Dual-Tier Test Suite Architecture

To ensure transparent compliance with hackathon verification standards, OreVeil enforces a clear dual-tier testing methodology:

| Test Tier | Scope & Purpose | Execution Environment | Mocking Policy |
| :--- | :--- | :--- | :--- |
| **Tier 1: Local Unit Tests** | Validates EVM error branches, invalid calldata sizes, and ABI encoding logic without incurring testnet gas. | Local Hardhat EVM (chainId: 31337) | Injects local bytecode override at `0x...0a01` solely to simulate negative revert paths (e.g., when precompile returns `false`). |
| **Tier 2: Live Testnet Integration** | Proves 100% real-world compatibility against live QoreChain infrastructure and real precompiles. | QoreChain Diana Testnet (chainId: 9800) | **100% Zero Mocks**. Real RPC queries, authentic `@qorechain/qoresign` keys, live precompile `0x...0a01` staticcalls. |

### Test Pass Status (2026-11-29 Verified Fresh-Clone Baseline)
- **Default `npm test` (23 Fresh-Clone V2 Suites, Zero Private Keys):** **432 passing, 0 pending, 0 failing** (`npm run build` = `0`).
- **Live Read-Only Verifier (`npm run verify:v2`):** **9/9 [PASSED]** on `0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0` (zero private keys required).
- **Portable Settlement Receipt Verifier:** `npm run verify:receipt:offline` (**4/4 [PASS]**) and `npm run verify:receipt` (**9/9 [PASS]** against live Diana).
- *(Operator-local-key suites `PreflightCheck.test.ts` & `WithdrawalTreePipeline.test.ts` are isolated under `npm run test:operator`; legacy V1 CLI dry-run suites `LiveDemoRun.test.ts` & `LiveWithdrawalRun.test.ts` remain under `npm run test:live`.)*

---

## 60-Second Juror Quickstart

> **Prerequisites:** **Node.js `>= 22.5.0`** (required for built-in `node:sqlite` used by the Watchtower and custody store; verified on `v24.19.0`) and `npm`. **No `.env` file or private keys are required** for any verification or test command below.

### 1. Clone, Install & Build
```bash
git clone https://github.com/youngcrypton/Orveil.git
cd Orveil
npm install
npm run build
```

### 2. Verify Live Diana V2 Deployment (Read-Only, Zero Gas, Zero Private Keys)
```bash
npm run verify:v2
```
*Verifies live Diana chain ID (`9800`), deployed V2 bytecode parity, owner/vault/timing lock (`600s` / `3600s`), `10.0 QOR` bond, live `0x...0a02` ML-DSA-87 key parity, and live Cosmos ML-KEM-1024 registry hash (`9/9 [PASSED]`).*

### 3. Verify Portable Settlement Receipt (Offline & Against Live Diana)
```bash
npm run verify:receipt:offline
npm run verify:receipt
```
*Independently verifies live Diana V2 Batch `#1` ([`deployments/receipt-v2-batch1.json`](deployments/receipt-v2-batch1.json)): canonical `143`B V2 DA hash, `4,627`B NIST FIPS 204 ML-DSA-87 signature, 7-field Merkle withdrawal proof, and live L1 storage parity (`4/4` offline, `9/9` on-chain).*

### 4. Run Full Active V2 Test Suite (23 Suites, 432 Passing, Zero Private Keys)
```bash
npm test
```

### 5. Run Independent Watchtower Single-Pass Audit (Read-Only)
```bash
npm run watchtower:once
```
*(Optional: refresh the pinned Diana CometBFT validator checkpoint first via `npx ts-node --files scripts/pin-comet-checkpoint.ts`.)*

### 6. Cross-Verify Using QoreX 1.2.5 Developer Mode (Zero Code)
Enable **Developer Mode** in QoreX (Settings on mobile, or click the version number 7 times in the extension):
- **PQC Inspector:** Inspect `0x7DE7d6CC73002f44A76334392555C9A4dDc0B561` (`qor10hnadnrnqqh5ffmrxsuj24wf5nwupdtp0zw8kt`) to verify on-chain ML-DSA-87 registration (`2,592`B, Proof-of-Possession active).
- **EVM Window Inspector:** Verify that OreVeil's window uses `nativeOnly: false` scoped strictly to `0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0` (never QoreX's default QOR-only window).
- **Transaction / Hybrid Inspector:** Inspect Batch `#1` (`0x5b691f9e...`) and Withdrawal (`0x142b21df...`) on Diana (`chainId: 9800`).
- **Simulation Workbench:** Dry-run EVM calls against `0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0` without signing or broadcasting.

### 7. Verify Cryptographic Bill of Materials (CBOM) & MCP Server
```bash
npm run audit:cbom
npm run mcp:server   # Starts JSON-RPC MCP server on stdio (Ctrl+C to exit)
```

---

## Project Structure

```
oreveil/
├── .env.example                  # Self-documenting environment configuration template
├── README.md                     # Master protocol documentation & juror verification hub
├── EVIDENCE.md                   # Verifiable Diana Testnet V2 & archived V1 receipts and proofs
├── THREAT_MODEL.md               # Formal post-quantum threat model & cryptographic boundaries
├── AI_USAGE.md                   # AI-native engineering architecture & human ownership statement
├── cbom.json                     # Certified CycloneDX 1.6 Cryptographic Bill of Materials
├── package.json                  # Dependencies, scripts, and official @qorechain SDK bindings
├── hardhat.config.ts             # Solidity 0.8.24 config with viaIR optimizer enabled
├── client/
│   └── orderClient.ts            # ML-KEM-1024 + AES-256-GCM sealing & ML-DSA-44/87/ECDSA order auth
├── contracts/
│   ├── OreVeilSettler.sol        # L1 V2 settlement vault, custody cutoffs, fraud slashing & 0x...0a01/0a02
│   ├── interfaces/
│   │   ├── IPQCVerifier.sol      # Native precompile 0x...0a01 interface (ML-DSA-87 verification)
│   │   └── IPQCStatus.sol        # Native precompile 0x...0a02 interface (PQC registration & PoP status)
│   └── test/                     # Local Hardhat mock harnesses for isolated negative-path testing
├── deployments/
│   ├── diana-v2.json             # Active Diana V2 contract deployment record (0x20451C81...)
│   ├── receipt-v2-batch1.json    # Portable settlement receipt for live Diana V2 Batch #1
│   ├── v2-batch1-withdrawal.json # Live Diana V2 7-field Merkle withdrawal proof artifact
│   ├── comet-checkpoint.json     # Pinned Diana CometBFT validator set checkpoint
│   ├── diana.json                # Archived V1 deployment record (0xc6dCB457...)
│   └── batch-3-withdrawals.json  # Archived V1 16-leaf Merkle withdrawal artifact
├── mcp/
│   └── oreveil-server.ts         # Model Context Protocol (MCP) server targeting active Diana V2
├── sequencer/
│   ├── matchingEngine.ts         # Frequent Batch Auction (FBA) uniform-price clearing & state roots
│   ├── batchSequencer.ts         # L1 batch anchor builder & NIST FIPS 204 (ML-DSA-87) signer
│   ├── batchEncoding.ts          # Canonical V2 binary DA serializer & strict decoder
│   ├── custodyStore.ts           # Deterministic SQLite L2 account & deposit custody ledger
│   ├── depositIngestor.ts        # Finalized L1 deposit indexer & cutoff verifier
│   └── orderInbox.ts             # Canonical pre-batch L2 order inbox with replay & expiry guards
├── watchtower/
│   ├── watcher.ts                # Autonomous CometBFT + MPT + SQLite state replayer & window monitor
│   └── autoChallenger.ts         # Durable SQLite SIGNED_OUTBOX fraud-challenge submitter
├── scripts/
│   ├── lib/
│   │   ├── preflightCheck.ts     # Pre-flight environment, PQC parity & account solvency checks
│   │   ├── deploymentGuards.ts   # Diana V2 pre-deploy & post-registration invariant guards
│   │   ├── safetyGuards.ts       # Consensus gas floor & QoreX 1.2.5 scoped EVM window guards
│   │   ├── offchainPipeline.ts   # Off-chain cryptographic execution & reversible state engine
│   │   ├── settlementReceipt.ts  # Portable settlement receipt builder & offline/on-chain verifier
│   │   ├── v2AdminActions.ts     # Pre-registration V2 timing & fee-vault configuration helpers
│   │   ├── dryRunSimulation.ts   # Pre-flight staticcall simulation engine
│   │   ├── liveBroadcast.ts      # Live on-chain transaction dispatcher & receipt extractor
│   │   ├── vaultIngress.ts       # Multi-asset deposit ingress pipeline
│   │   ├── withdrawalTreePipeline.ts # 7-field V2 Merkle withdrawal tree & proof generator
│   │   └── merkleWithdrawalEgress.ts # Live on-chain trustless Merkle withdrawal egress engine
│   ├── verify-settler-v2.ts      # Read-only 9-check live Diana V2 contract verifier
│   ├── verify-settlement-receipt.ts # Standalone CLI verifier for portable settlement receipts
│   ├── pin-comet-checkpoint.ts   # Fetches & pins live Diana CometBFT validator checkpoint
│   ├── live-v2-lifecycle.ts      # Custody-backed V2 deposit -> settleBatch -> withdrawal runner
│   ├── configure-settler-v2.ts   # Pre-registration V2 timing & trustedFeeVault runner
│   ├── register-sequencer-v2.ts  # V2 sequencer registration & 10.0 QOR bond runner
│   ├── open-scoped-evm-window.ts # Opens V2-scoped EVM window (nativeOnly=false, allowedTargets)
│   ├── live-demo-run.ts          # Dual-mode FBA CLI runner (--v2, --mldsa-orders, --dry-run)
│   ├── live-withdrawal-run.ts    # Dual-mode withdrawal CLI runner (--v2, --dry-run)
│   ├── claim-swap-badge.ts       # Live Cosmos AMM Pool #2 swap pipeline (Ship Weeks Badge #4)
│   └── generate-cbom.ts          # Automated CycloneDX 1.6 CBOM generator via @qorechain/qorescan
└── test/
    ├── sdk-connection.test.ts    # Live Diana testnet RPC & precompile 0x...0a01/0a02 verification
    ├── helpers/                  # Independent FBA reference matcher & deterministic crypto test vectors
    ├── integration/
    │   ├── V2EndToEnd.test.ts    # Full V2 deposit -> FBA settle -> 600s wait -> withdraw -> Watchtower E2E
    │   ├── LocalAcceptance.test.ts # Comprehensive Stages 2–8 local acceptance suite
    │   ├── LiveDemoRun.test.ts   # Legacy V1 CLI dry-run integration test
    │   └── LiveWithdrawalRun.test.ts # Legacy V1 withdrawal CLI dry-run integration test
    └── unit/                     # 31 modular unit test suites (23 fresh-clone V2 suites in npm test: 432 passing)
```

---

## Diana Testnet Deployment Parameters

| Parameter | Specification | Canonical Resource / Value |
| :--- | :--- | :--- |
| **EVM Chain ID** | `9800` | `https://evm-testnet.qore.host` |
| **Cosmos Chain ID** | `qorechain-diana` | RPC: `https://rpc-testnet.qore.host` / REST: `https://api-testnet.qore.host` |
| **Native Denom** | `uqor` | $1\text{ QOR} = 10^6\text{ uqor}$ (Exponent: 6) |
| **Minimum Gas Price Floor** | `0.1 uqor` | Enforced consensus floor: `100,000,000,000 wei` |
| **Settler Vault V2 (Active)** | `OreVeilSettler.sol` (V2) | [`0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0`](https://explore.qore.network/address/0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0) |
| **Settler Vault V1 (Archived)** | `OreVeilSettler.sol` (V1) | [`0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44`](https://explore.qore.network/address/0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44) |
| **PQC Verifier Precompile** | ML-DSA-87 Verifier | `0x0000000000000000000000000000000000000a01` |
| **PQC Key Status Precompile**| Key Registration Status | `0x0000000000000000000000000000000000000a02` |
| **Block Explorer** | Diana Explorer | [https://explore.qore.network](https://explore.qore.network) |

---

## Local Pre-Deployment Acceptance & V2 Verification

The full V2 protocol lifecycle can be reproduced locally on Hardhat EVM (`chainId: 31337`):

```bash
# 1. Compile Solidity contracts and run TypeScript typechecking
npx hardhat compile
npx tsc --noEmit

# 2. Run the complete end-to-end local acceptance suite (Stages 2–8)
npm run test:acceptance

# 3. Run the core Watchtower, Custody, Settler, Deployment-Guard & Safety-Guard suites
npx hardhat test test/unit/WatchtowerHardening.test.ts test/unit/WatchtowerAutoChallenge.test.ts test/unit/Stage6CustodyAccounting.test.ts test/unit/Stage6CustodySafety.test.ts test/unit/Stage6DepositIngestion.test.ts test/unit/OreVeilSettler.test.ts test/unit/DeploymentGuards.test.ts test/unit/ScopedEvmWindow.test.ts test/unit/SafetyGuards.test.ts
```

### Local vs. Live Diana Boundary
- **Verified Locally with Real Cryptography:** NIST FIPS 204 (`ML-DSA-87` via `@qorechain/qoresign` and `ML-DSA-44` `qledger-v1` via `@noble/post-quantum/ml-dsa.js`), NIST FIPS 203 (`ML-KEM-1024` + `AES-256-GCM` via `@noble/post-quantum/ml-kem.js` and `client/orderClient.ts`), deterministic FBA trade matching (`sequencer/matchingEngine.ts`), V2 `OreVeilSettler` fraud challenges (`challengeBatch` / `challengeStateTransition`), Watchtower `startDaemon()` / independent SQLite `wt_*` custody reconstruction, durable `SIGNED_OUTBOX` crash recovery, `pqc_evm_window_used` alerting, and QoreX 1.2.5 `nativeOnly` / `0x...0a02` drift guards. Note: Client order signatures support `MLDSA44` (`qledger-v1`, `signOrderMLDSA44` / `requirePqOrderAuth=true`), `MLDSA` (`signOrderMLDSA` / `--mldsa-orders`), and backward-compatible `ECDSA`; batch anchoring on L1 strictly requires `ML-DSA-87`.
- **Verified Live on Diana (`chainId: 9800`):** Full V2 lifecycle on `0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0`: deployment (`#10845301`), scoped EVM authorization window (`#10848748`), `challengeWindow = 600s` / `livenessTimeout = 3600s` (`#10849471`), `trustedFeeVault` (`#10849473`), sequencer registration with `10.0 QOR` bond (`#10849785`), live L1 deposit (`0.02 QOR`, `#10862493`), live Batch `#1` `settleBatch` (`4,627`B ML-DSA-87 via `0x...0a01`, `143`B V2 DA, `#10862739`), `720s >= 600s` challenge-window wait, live 7-field Merkle withdrawal (`0.01 QOR`, `#10863245`), replay rejection (`WithdrawalAlreadyProcessed`), independent live Watchtower CometBFT + MPT + SQLite audit (`HEALTHY_AND_VERIFIED`), `verify-settler-v2.ts` (`9/9 [PASSED]`), and ML-KEM-1024 Cosmos registry (`#10372805`).
- **Explicit Scope & Post-Hackathon Deferrals:** Live Batch `#1` exercised L1 deposit custody + ML-DSA-87 settlement + 7-field Merkle withdrawal (`marketsCount = 0`); multi-asset FBA order matching is verified locally in Hardhat (`V2EndToEnd.test.ts`, `LocalAcceptance.test.ts`, `MatchingEngine.test.ts`) and via live Diana `staticCall` (`live-demo-run.ts --v2 --mldsa-orders --dry-run`). Live on-chain fraud slashing (`challengeBatch`/`challengeStateTransition`) and dedicated challenger EOA funding (`OREVEIL_AUTO_CHALLENGE=false` default) and Diana PQC multisig `Ownable` governance transfer are deferred post-hackathon. `@qorechain/rdk` is listed in `package.json` but is unused (OreVeil uses EVM calldata DA + `@qorechain/qoresign` + `@qorechain/sdk`).

### Diana V2 Deployment & Operations Runbook

> **Status:** **Stages 1–5 Complete on Diana Testnet.** V2 is live at `0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0` (`deployments/diana-v2.json`). Never run `--broadcast` or `OREVEIL_BROADCAST=true` commands without explicit operator approval.

1. **Run local verification**:
   ```bash
   npx hardhat compile && npx tsc --noEmit && npm run test:acceptance
   ```
2. **Review deployer address & window parameters** (dry-run by default; no signer initialized, no broadcast):
   ```bash
   npx ts-node scripts/reopen-evm-window.ts
   ```
3. **Reopen deployer's unscoped EVM authorization window** *(requires `--broadcast` & explicit human approval; skip if an unscoped window is already live)*:
   ```bash
   npx ts-node scripts/reopen-evm-window.ts --broadcast
   ```
4. **Dry-run & deploy `OreVeilSettler` V2** *(enforces `chainId=9800`, approved deployer, live window, and no existing `diana-v2.json`)*:
   ```powershell
   $env:OREVEIL_DRY_RUN="true"; npx hardhat run scripts/deploy-settler.ts --network diana
   Remove-Item Env:OREVEIL_DRY_RUN; npx hardhat run scripts/deploy-settler.ts --network diana
   ```
5. **Confirm V2 deployment record**: Verify `deployments/diana-v2.json` was created from `receipt.status === 1` with the deployed V2 contract address.
6. **Open scoped post-deployment EVM authorization window** *(dry-run by default; requires `--broadcast`)*:
   ```bash
   npx ts-node scripts/open-scoped-evm-window.ts
   npx ts-node scripts/open-scoped-evm-window.ts --broadcast
   ```
7. **Configure timing (`600s` / `3600s`) and `trustedFeeVault` (pre-registration)** *(dry-run by default; requires `OREVEIL_BROADCAST=true`)*:
   ```powershell
   npx hardhat run scripts/configure-settler-v2.ts --network diana
   $env:OREVEIL_BROADCAST="true"; npx hardhat run scripts/configure-settler-v2.ts --network diana
   ```
8. **Register sequencer & `10.0 QOR` bond** *(dry-run by default; requires `OREVEIL_BROADCAST=true`)*:
   ```powershell
   npx hardhat run scripts/register-sequencer-v2.ts --network diana
   $env:OREVEIL_BROADCAST="true"; npx hardhat run scripts/register-sequencer-v2.ts --network diana
   ```
9. **Run read-only post-deployment verifier** *(read-only; falls back to `OREVEIL_FEE_VAULT` / `OREVEIL_REFUND_ADDRESS` when `OREVEIL_EXPECTED_*` are unset)*:
   ```bash
   npx ts-node scripts/verify-settler-v2.ts
   ```

---

## Authors & Core Protocol Team

OreVeil was designed, architected, and built by its core engineering team:

- **Young Crypton** ([`youngcrypton <goodyemegbue@gmail.com>`](https://github.com/youngcrypton)) — Lead Protocol Architect & Cryptographic Systems Designer
- **Damian** ([`Damian <Oludegbeopemipo@gmail.com>`](https://github.com/youngcrypton)) — Settlement & Smart Contract Infrastructure Engineer

---

## License

This project is licensed under the [MIT License](LICENSE).
