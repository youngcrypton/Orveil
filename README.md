<div align="center">

<img src="assets/brand/oreveil-banner.jpg" alt="OreVeil — Private Auctions. Verified Settlement." width="760" />

### Post-Quantum Frequent Batch Auction (FBA) Rollup on QoreChain Diana Testnet

[![Built on QoreChain](https://build.qorechain.io/badge/oreveil.svg)](https://build.qorechain.io/p/oreveil)
[![Diana Testnet](https://img.shields.io/badge/Diana%20Testnet-Chain%20ID%209800-059669?style=flat)](https://explore.qore.network/address/0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0)
[![Tests Passing](https://img.shields.io/badge/npm%20test-432%20Passing%20(23%20Suites)-16a34a?style=flat)](https://github.com/youngcrypton/Orveil)
[![NIST FIPS 204](https://img.shields.io/badge/FIPS%20204-ML--DSA--87%20%26%20ML--DSA--44-2563eb?style=flat)](https://csrc.nist.gov/pubs/fips/204/final)
[![NIST FIPS 203](https://img.shields.io/badge/FIPS%20203-ML--KEM--1024%20%2B%20AES--GCM-7c3aed?style=flat)](https://csrc.nist.gov/pubs/fips/203/final)
[![MCP Server](https://img.shields.io/badge/AI--Native-MCP%20Server-d97706?style=flat)](mcp/oreveil-server.ts)
[![License: MIT](https://img.shields.io/badge/License-MIT-475569?style=flat)](LICENSE)

</div>

---

**OreVeil** is a post-quantum Frequent Batch Auction (FBA) execution and settlement rollup deployed on **QoreChain Diana Testnet (`chainId: 9800`)**. Trader orders are encrypted client-side with NIST FIPS 203 (**ML-KEM-1024** + **AES-256-GCM**) to eliminate public mempool front-running and sandwich attacks, matched off-chain at a single **Uniform Clearing Price ($p^*$)**, published as canonical Layer 1 Data Availability calldata, anchored on-chain using NIST FIPS 204 (**ML-DSA-87**) signatures verified by QoreChain's native EVM precompile `0x...0a01`, audited independently by an autonomous **CometBFT + MPT + SQLite Watchtower**, and exited permissionlessly via **7-field Merkle withdrawal proofs** after a mandatory `600s` fraud challenge window.

> **3-Algorithm Post-Quantum Separation:** On-chain L1 batch settlement (`settleBatch`) and QoreChain EVM authorization windows require **ML-DSA-87** (NIST FIPS 204, `0x...0a01` & `0x...0a02`); confidential order sealing uses **ML-KEM-1024 + AES-256-GCM** (NIST FIPS 203); L2 trader order authorization supports self-authenticating **ML-DSA-44** (`qledger-v1` via `deriveL2AddressFromMLDSA44` / `signOrderMLDSA44` / `requirePqOrderAuth=true`), **ML-DSA-87** (`signOrderMLDSA`), and backward-compatible **EIP-712 ECDSA**.

---

## Core Protocol Capabilities & Verification Matrix

Every protocol capability below can be verified independently on a fresh clone with **zero `.env` configuration and zero private keys** (all 23 active V2 suites pass under `npm test` with `432 passing, 0 pending, 0 failing`):

| # | Protocol Capability | Implementation Module | On-Chain Proof / Verified Invariant | Executable Test / Verification Command |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **ML-KEM-1024 Confidential Order Sealing & Key Rotation** | [`client/orderClient.ts`](client/orderClient.ts) (`VerifiedKemContext`, `SequencerKemKeyRing`) | `1,568`B Kyber ciphertext + AES-256-GCM AAD; Cosmos KEM Registry (`#10372805`): [`767C5941...`](https://explore.qore.network/tx/767C59413D80DA843CC11C2D81164267E0993625B93E70EAFF7D8BA21A4961B5) | `npx hardhat test test/unit/OrderSealing.test.ts test/unit/KemRegistryVerification.test.ts` |
| **2** | **3-Algorithm Order Auth (`ML-DSA-44` / `87` / `ECDSA`) & Canonical Inbox** | [`client/orderClient.ts`](client/orderClient.ts)<br>[`sequencer/orderInbox.ts`](sequencer/orderInbox.ts) | Self-authenticating `qledger-v1` ML-DSA-44 (`1,312`B pk / `2,420`B sig) + monotonic SQLite pre-batch inbox root & replay guards | `npx hardhat test test/unit/WorkshopExtensions.test.ts` |
| **3** | **Deterministic FBA Uniform-Price Clearing & 500-Order Fuzzing** | [`sequencer/matchingEngine.ts`](sequencer/matchingEngine.ts)<br>[`test/helpers/referenceMatcher.ts`](test/helpers/referenceMatcher.ts) | Uniform clearing price ($p^*$), BCS decoupled marginal rationing, Hamilton-Hare multi-decimal zero-wei conservation | `npx hardhat test test/unit/MatchingEngine.test.ts test/unit/FuzzChaosEngine.test.ts` |
| **4** | **Canonical L1 Calldata DA, Custody Ledger & `N=256` Gas Benchmarks** | [`sequencer/batchEncoding.ts`](sequencer/batchEncoding.ts)<br>[`sequencer/custodyStore.ts`](sequencer/custodyStore.ts)<br>[`sequencer/depositIngestor.ts`](sequencer/depositIngestor.ts) | Deterministic binary V2 DA encoding, blockhash deposit cutoffs, `N=256` worst-case gas `4.27M` (`85.8%` below SDK cap) | `npx hardhat test test/unit/BatchEncoding.test.ts test/unit/Stage6CustodyAccounting.test.ts test/unit/Stage6DepositIngestion.test.ts test/unit/GasCapacityBenchmark.test.ts` |
| **5** | **ML-DSA-87 Quantum Batch Settlement (`0x...0a01` & `0x...0a02`)** | [`sequencer/batchSequencer.ts`](sequencer/batchSequencer.ts)<br>[`contracts/OreVeilSettler.sol`](contracts/OreVeilSettler.sol)<br>[`scripts/lib/offchainPipeline.ts`](scripts/lib/offchainPipeline.ts) | `4,627`B FIPS 204 sig verified on Diana L1 (`#10862739`): [`0x5b691f9e...`](https://explore.qore.network/tx/0x5b691f9e7bd802318b4abc22e5dcfe7a0407bb1986670b699be2be4e1c9a074b) + `10.0 QOR` bond | `npm run verify:v2`<br>`npx hardhat test test/unit/OreVeilSettler.test.ts test/unit/BatchSequencer.test.ts test/unit/OffchainPipeline.test.ts` |
| **6** | **Permissionless 7-Field Merkle Withdrawals & Custody Safety** | [`contracts/OreVeilSettler.sol`](contracts/OreVeilSettler.sol)<br>[`scripts/lib/withdrawalTreePipeline.ts`](scripts/lib/withdrawalTreePipeline.ts) | `600s` challenge window + 7-field leaf proof + replay block; live withdrawal (`#10863245`): [`0x142b21df...`](https://explore.qore.network/tx/0x142b21df215894bbd0e6cb53fa3543e1c537407bef8e9b933b7695464b5b1bdc) | `npx hardhat test test/integration/V2EndToEnd.test.ts test/unit/Stage6CustodySafety.test.ts` |
| **7** | **Portable Settlement Receipts & Standalone Verifier** | [`scripts/lib/settlementReceipt.ts`](scripts/lib/settlementReceipt.ts)<br>[`scripts/verify-settlement-receipt.ts`](scripts/verify-settlement-receipt.ts) | [`deployments/receipt-v2-batch1.json`](deployments/receipt-v2-batch1.json): `4/4` offline (`pqVerify`, DA, Merkle) & `9/9` live Diana L1 checks | `npm run verify:receipt:offline`<br>`npm run verify:receipt` |
| **8** | **CometBFT + MPT + SQLite Watchtower & Window Monitor** | [`watchtower/watcher.ts`](watchtower/watcher.ts)<br>[`deployments/comet-checkpoint.json`](deployments/comet-checkpoint.json) | `+2/3` CometBFT quorum, `parentHash` chain, receipt MPT proofs, Diana v3.2.9 `pqc_evm_window_used` (`HEALTHY_AND_VERIFIED`) | `npm run watchtower:once`<br>`npx hardhat test test/unit/Watchtower.test.ts test/unit/WatchtowerHardening.test.ts` |
| **9** | **On-Chain Fraud Slashing & Durable `SIGNED_OUTBOX` Recovery** | [`contracts/OreVeilSettler.sol`](contracts/OreVeilSettler.sol)<br>[`watchtower/autoChallenger.ts`](watchtower/autoChallenger.ts) | `challengeBatch` (Reasons `1–5`) & `challengeStateTransition` (Reasons `6–7`) slash `10.0 QOR` bond (`50%` reward / `50%` burn) | `npm run test:acceptance`<br>`npx hardhat test test/unit/WatchtowerAutoChallenge.test.ts` |
| **10** | **QoreX 1.2.5 Scoped EVM Window & PQC Drift Guards** | [`scripts/lib/safetyGuards.ts`](scripts/lib/safetyGuards.ts)<br>[`scripts/lib/deploymentGuards.ts`](scripts/lib/deploymentGuards.ts) | Enforces `nativeOnly === false`, V2 `allowedTargets`, gas floor (`>= 100 gwei`), and `0x...0a02` vs `sequencerPublicKey` parity | `npx hardhat test test/unit/SafetyGuards.test.ts test/unit/ScopedEvmWindow.test.ts test/unit/DeploymentGuards.test.ts` |
| **11** | **AI-Native MCP Server & Cosmos AMM Pool #2 Integration** | [`mcp/oreveil-server.ts`](mcp/oreveil-server.ts)<br>[`scripts/claim-swap-badge.ts`](scripts/claim-swap-badge.ts) | 4 live Diana JSON-RPC tools via `@qorechain/mcp` + live Cosmos Pool #2 swap (`#10484670`): [`660C8D14...`](https://explore.qore.network/tx/660C8D14A29D97358C235DBEB1BC2BE7FDCDACE25FD0E3B03A2101A585B8D415) | `npx hardhat test test/unit/McpServer.test.ts`<br>`npm run mcp:server` |
| **12** | **Formal Post-Quantum Threat Model & CycloneDX 1.6 CBOM** | [`THREAT_MODEL.md`](THREAT_MODEL.md)<br>[`cbom.json`](cbom.json)<br>[`scripts/generate-cbom.ts`](scripts/generate-cbom.ts) | Shor resistance proof, precompile empty-return guard, MEV & slashing boundaries, certified `@qorechain/qorescan` CBOM | `npm run audit:cbom`<br>`npx hardhat test test/unit/CbomAudit.test.ts` |

*Operator-key suites (`PreflightCheck.test.ts`, `WithdrawalTreePipeline.test.ts`) are isolated under `npm run test:operator`, and live-key broadcast suites under `npm run test:live`.*

---

## Verified Diana Testnet Evidence Ledger (`OreVeilSettler` V2)

Active Settlement Contract: [`0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0`](https://explore.qore.network/address/0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0) ([`deployments/diana-v2.json`](deployments/diana-v2.json), verified `9/9 [PASSED]` via `npm run verify:v2`).

| Operation | Parameters / On-Chain Result | Diana Block | Mined Transaction Receipt |
| :--- | :--- | :---: | :--- |
| **V2 Settler Deployment** | `0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0` (`4,445,688` gas) | `#10845301` | [`0x0aaccde6140f23f4004b518cd5a78df087859b96d84af3886dd9027ff7d3e45f`](https://explore.qore.network/tx/0x0aaccde6140f23f4004b518cd5a78df087859b96d84af3886dd9027ff7d3e45f) |
| **Scoped EVM Window** | V2-only `allowedTargets`, `nativeOnly: false` | `#10848748` | [`790583A8FC691F450295D21DCE27A6965A87CF5DB5539556A602C6635106AA17`](https://explore.qore.network/tx/790583A8FC691F450295D21DCE27A6965A87CF5DB5539556A602C6635106AA17) |
| **Timing Configuration** | `challengeWindow = 600s`, `livenessTimeout = 3600s` (locked) | `#10849471` | [`0x96cd75500fb0b0c7d56b606f7f8f91e19b42977ce4a8b42524578c2849c4c094`](https://explore.qore.network/tx/0x96cd75500fb0b0c7d56b606f7f8f91e19b42977ce4a8b42524578c2849c4c094) |
| **Trusted Fee Vault** | `0x7DE7d6CC73002f44A76334392555C9A4dDc0B561` (locked) | `#10849473` | [`0xc152b5d21d57b1e03751e3eb2c18006b9694efabaa267eab479b4e779fa0a68a`](https://explore.qore.network/tx/0xc152b5d21d57b1e03751e3eb2c18006b9694efabaa267eab479b4e779fa0a68a) |
| **Sequencer Registration** | `10.0 QOR` slashable bond + `0x...0a02` PQC parity | `#10849785` | [`0xd8f6822619f528c2de0d7b721f94b1c7f343dde3d311c4cf272422eea7c9dc92`](https://explore.qore.network/tx/0xd8f6822619f528c2de0d7b721f94b1c7f343dde3d311c4cf272422eea7c9dc92) |
| **Live Deposit #1** | `depositNative()` (`0.02 QOR` L1 custody, `184,609` gas) | `#10862493` | [`0x9e07a7b75ac81386ff1a28fc960f8c71ae981462395765afe5c22846cdada7d9`](https://explore.qore.network/tx/0x9e07a7b75ac81386ff1a28fc960f8c71ae981462395765afe5c22846cdada7d9) |
| **Live Batch #1 Settlement** | `settleBatch()` (`4,627`B ML-DSA-87 via `0x...0a01`, `143`B DA) | `#10862739` | [`0x5b691f9e7bd802318b4abc22e5dcfe7a0407bb1986670b699be2be4e1c9a074b`](https://explore.qore.network/tx/0x5b691f9e7bd802318b4abc22e5dcfe7a0407bb1986670b699be2be4e1c9a074b) |
| **Live Merkle Withdrawal** | `executeWithdrawal()` (`0.01 QOR`, `720s >= 600s` wait, 7-field leaf) | `#10863245` | [`0x142b21df215894bbd0e6cb53fa3543e1c537407bef8e9b933b7695464b5b1bdc`](https://explore.qore.network/tx/0x142b21df215894bbd0e6cb53fa3543e1c537407bef8e9b933b7695464b5b1bdc) |
| **Live Watchtower Audit** | CometBFT + MPT + SQLite (`#10862490..#10863250`, `10.01 QOR` balance) | `#10863250` | `HEALTHY_AND_VERIFIED` (`1` deposit, `1` batch, `1` withdrawal, `0` divergence) |
| **Sequencer KEM Registry** | ML-KEM-1024 Public Key (`1,568`B) registered on Cosmos | `#10372805` | [`767C59413D80DA843CC11C2D81164267E0993625B93E70EAFF7D8BA21A4961B5`](https://explore.qore.network/tx/767C59413D80DA843CC11C2D81164267E0993625B93E70EAFF7D8BA21A4961B5) |

*Full gas breakdowns, architectural scope disclosures, and archived V1 historical receipts (`0xc6dCB457...`) are documented in [`EVIDENCE.md`](EVIDENCE.md).*

---

## 60-Second Quickstart (Fresh Clone, Zero Private Keys)

> **Prerequisites:** **Node.js `>= 22.5.0`** (required for built-in `node:sqlite`; verified on `v24.19.0`) and `npm`. **No `.env` file or private keys are required** for any command below.

### 1. Clone, Install & Build
```bash
git clone https://github.com/youngcrypton/Orveil.git
cd Orveil
npm install
npm run build
```

### 2. Verify Live Diana V2 Contract State (Read-Only, Zero Gas)
```bash
npm run verify:v2
```
*Checks Diana chain ID (`9800`), deployed V2 bytecode parity, locked timing (`600s` / `3600s`) and fee vault, `10.0 QOR` bond, live `0x...0a02` ML-DSA-87 key parity, and live Cosmos ML-KEM-1024 registry hash (`9/9 [PASSED]`).*

### 3. Verify Portable Settlement Receipt (Offline & Live Diana)
```bash
npm run verify:receipt:offline
npm run verify:receipt
```
*Verifies [`deployments/receipt-v2-batch1.json`](deployments/receipt-v2-batch1.json): canonical `143`B V2 DA hash, `4,627`B NIST FIPS 204 ML-DSA-87 signature, 7-field Merkle withdrawal proof, and live L1 storage parity (`4/4` offline, `9/9` on-chain).*

### 4. Run Full Active V2 Test Suite (23 Suites, 432 Passing)
```bash
npm test
```

### 5. Run Independent Watchtower Single-Pass Audit (Read-Only)
```bash
npm run watchtower:once
```
*(Optional: refresh the pinned Diana CometBFT checkpoint first via `npx ts-node --files scripts/pin-comet-checkpoint.ts`.)*

### 6. Verify CBOM, MCP Server & QoreX 1.2.5 Developer Mode
```bash
npm run audit:cbom
npm run mcp:server   # Starts JSON-RPC MCP server on stdio (Ctrl+C to exit)
```
In **QoreX 1.2.5 Developer Mode** (Settings on mobile, or 7-tap version in extension), you can independently cross-check `0x7DE7d6CC73002f44A76334392555C9A4dDc0B561` in the **PQC Inspector**, verify the V2-scoped `nativeOnly: false` window in the **EVM Window Inspector**, and inspect Batch `#1` (`0x5b691f9e...`) & Withdrawal (`0x142b21df...`) in the **Transaction / Hybrid Inspector**.

---

## System Architecture & Cryptographic Flow

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                            OreVeil Rollup Architecture                      │
│                                                                             │
│  1. CLIENT ORDER AUTH & SEALING (ML-DSA-44/87 + ML-KEM-1024 + AES-256-GCM)  │
│  ┌───────────────────────┐                                                  │
│  │ Trader Client         │ ── Sealed Order Envelope ──────────────────────┐ │
│  │ (orderClient.ts)      │    • 1,568-byte ML-KEM-1024 Ciphertext         │ │
│  │ • VerifiedKemContext  │    • AES-256-GCM Payload + Domain-Bound AAD    │ │
│  └───────────────────────┘                                                │ │
│                                                                           │ │
│  2. DISCRETE-TIME FREQUENT BATCH AUCTION (UNIFORM CLEARING PRICE)         ▼ │
│  ┌────────────────────────────────────────────────────────────────────────┐ │
│  │ Off-Chain FBA Sequencer (orderInbox.ts, matchingEngine.ts, sequencer)  │ │
│  │ • Enqueues & decapsulates epoch orders (Zero Public Mempool Leakage)   │ │
│  │ • Computes Uniform Clearing Price (p*) maximizing matched volume       │ │
│  │ • Encodes canonical V2 DA calldata + Sparse Merkle State/Exit Roots    │ │
│  │ • Signs 11-field batch commitment with NIST FIPS 204 (ML-DSA-87)       │ │
│  └───────────────────────────────────┬────────────────────────────────────┘ │
│                                      │                                      │
│  3. ON-CHAIN QUANTUM SETTLEMENT      │ settleBatch(...) Calldata            │
│  ┌───────────────────────────────────▼────────────────────────────────────┐ │
│  │ QoreChain Diana L1 Vault (OreVeilSettler.sol V2 at 0x20451C81...)      │ │
│  │ • Verifies 0x...0a02 PQC registration/PoP & blockhash deposit cutoff   │ │
│  │ • Calls Native Precompile 0x...0a01 to verify 4,627-byte ML-DSA-87 sig │ │
│  │ • Anchors newStateRoot, withdrawalRoot & dataHash; starts 600s window  │ │
│  └───────────────────────────────────┬────────────────────────────────────┘ │
│                                      │                                      │
│  4. WATCHTOWER AUDITING & EGRESS     ▼                                      │
│  ┌────────────────────────────────────────────────────────────────────────┐ │
│  │ • Watchtower: CometBFT finality + MPT receipts + SQLite custody replay │ │
│  │ • Fraud Slashing: challengeBatch / challengeStateTransition (10 QOR)   │ │
│  │ • Permissionless Exit: executeWithdrawal(...) with 7-Field V2 Proof    │ │
│  └────────────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Dual-Tier Verification & Trust Model
- **Tier 1 (Local Hardhat EVM, `chainId: 31337`):** All cryptography (`ML-DSA-87`, `ML-DSA-44`, `ML-KEM-1024`, `AES-256-GCM`) executes against real cryptographic libraries (`@qorechain/qoresign`, `@noble/post-quantum`, `@qorechain/sdk`). Isolated contract mocks in `contracts/test/` are used strictly to test negative EVM revert paths without spending gas.
- **Tier 2 (Live QoreChain Diana Testnet, `chainId: 9800`):** Zero mocks — real RPC calls, real `0x...0a01` / `0x...0a02` precompile execution, live Cosmos KEM registration, and verifiable on-chain receipts.
- **Security Boundaries:** See [`THREAT_MODEL.md`](THREAT_MODEL.md) for the formal Shor's algorithm proof, precompile empty-return guard (`returnData.length == 32`), MEV scope, QoreX 1.2.5 operational safeguards, and explicit single-sequencer trust assumptions.

---

## Project Structure

```
oreveil/
├── assets/brand/oreveil-banner.jpg   # Official OreVeil brand lockup banner
├── .env.example                      # Environment template targeting active V2 (0x20451C81...)
├── README.md                         # Protocol documentation & verification hub
├── EVIDENCE.md                       # Live Diana V2 receipts, gas benchmarks & V1 appendix
├── THREAT_MODEL.md                   # Formal post-quantum threat model & mitigation matrix
├── AI_USAGE.md                       # Human ownership & AI-native engineering disclosure
├── cbom.json                         # Certified CycloneDX 1.6 Cryptographic Bill of Materials
├── package.json                      # Dependencies, Node >=22.5 engine & verification scripts
├── hardhat.config.ts                 # Solidity 0.8.24 config with viaIR optimizer enabled
├── client/
│   └── orderClient.ts                # ML-KEM-1024 + AES-256-GCM sealing & ML-DSA-44/87/ECDSA auth
├── contracts/
│   ├── OreVeilSettler.sol            # L1 V2 settlement vault, cutoffs, fraud slashing & 0x...0a01/0a02
│   ├── interfaces/                   # IPQCVerifier.sol (0x...0a01) & IPQCStatus.sol (0x...0a02)
│   └── test/                         # Local Hardhat mock harnesses for negative-path unit tests
├── deployments/
│   ├── diana-v2.json                 # Active Diana V2 contract deployment record (0x20451C81...)
│   ├── receipt-v2-batch1.json        # Portable settlement receipt for live Diana V2 Batch #1
│   ├── v2-batch1-withdrawal.json     # Live Diana V2 7-field Merkle withdrawal proof artifact
│   ├── comet-checkpoint.json         # Pinned Diana CometBFT validator set checkpoint
│   ├── diana.json                    # Archived V1 deployment record (0xc6dCB457...)
│   └── batch-3-withdrawals.json      # Archived V1 16-leaf Merkle withdrawal artifact
├── mcp/
│   └── oreveil-server.ts             # Model Context Protocol (MCP) server targeting active Diana V2
├── sequencer/
│   ├── matchingEngine.ts             # FBA uniform-price clearing, BCS rationing & Hamilton-Hare math
│   ├── batchSequencer.ts             # L1 batch anchor builder & ML-DSA-87 signer
│   ├── batchEncoding.ts              # Canonical V2 binary DA serializer & strict decoder
│   ├── custodyStore.ts               # Deterministic SQLite L2 account & deposit custody ledger
│   ├── depositIngestor.ts            # Finalized L1 deposit indexer & cutoff verifier
│   └── orderInbox.ts                 # Canonical pre-batch L2 order inbox with replay & expiry guards
├── watchtower/
│   ├── watcher.ts                    # CometBFT + MPT + SQLite state replayer & window monitor
│   └── autoChallenger.ts             # Durable SQLite SIGNED_OUTBOX fraud-challenge submitter
├── scripts/
│   ├── verify-settler-v2.ts          # Read-only 9-check live Diana V2 verifier (zero private keys)
│   ├── verify-settlement-receipt.ts  # Offline & on-chain portable settlement receipt verifier
│   ├── pin-comet-checkpoint.ts       # Fetches & pins live Diana CometBFT validator checkpoint
│   ├── live-v2-lifecycle.ts          # Custody-backed V2 deposit -> settleBatch -> withdrawal runner
│   ├── generate-cbom.ts              # Automated CycloneDX 1.6 CBOM generator via @qorechain/qorescan
│   └── lib/                          # Guards, off-chain FBA pipeline, receipt builder & withdrawal tree
└── test/
    ├── helpers/                      # Cleanroom FBA reference matcher & deterministic test vectors
    ├── integration/                  # V2EndToEnd.test.ts, LocalAcceptance.test.ts & live CLI suites
    └── unit/                         # 31 modular unit suites (23 fresh-clone V2 suites in npm test)
```

---

## Diana Testnet Parameters

| Parameter | Specification | Canonical Value |
| :--- | :--- | :--- |
| **EVM Chain ID** | `9800` | `https://evm-testnet.qore.host` |
| **Cosmos Chain ID** | `qorechain-diana` | RPC: `https://rpc-testnet.qore.host` / REST: `https://api-testnet.qore.host` |
| **Native Denom** | `uqor` | $1\text{ QOR} = 10^6\text{ uqor}$ (`18` decimals on EVM) |
| **Minimum Gas Price Floor** | `0.1 uqor` | `100,000,000,000 wei` (`100 gwei`) |
| **Settler Vault V2 (Active)** | `OreVeilSettler.sol` (V2) | [`0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0`](https://explore.qore.network/address/0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0) |
| **Settler Vault V1 (Archived)** | `OreVeilSettler.sol` (V1) | [`0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44`](https://explore.qore.network/address/0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44) |
| **PQC Verifier Precompile** | ML-DSA-87 Verification | `0x0000000000000000000000000000000000000a01` |
| **PQC Key Status Precompile** | Key Registration & PoP | `0x0000000000000000000000000000000000000a02` |
| **Block Explorer** | Diana Explorer | [https://explore.qore.network](https://explore.qore.network) |

---

## Core Protocol Team

- **Young Crypton** ([`youngcrypton <goodyemegbue@gmail.com>`](https://github.com/youngcrypton)) — Lead Protocol Architect & Cryptographic Systems Designer
- **Damian** ([`Damian1 <Oludegbeopemipo@gmail.com>`](https://github.com/youngcrypton)) — Settlement & Smart Contract Infrastructure Engineer

---

## License

This project is licensed under the [MIT License](LICENSE).
