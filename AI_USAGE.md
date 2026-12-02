# OreVeil: AI-Native Engineering Architecture & Human Ownership Statement

This document details the artificial intelligence engineering methodology, operational constraints, and agentic workflows utilized during the development of **OreVeil**. It fulfills all submission requirements for the **Best AI-Native Build Special Award** on [build.qorechain.io](https://build.qorechain.io).

---

## 1. Executive Summary & Human Protocol Architecture

### 1.1 Core Human Ownership & Authorship
OreVeil was conceived, architected, directed, and solely owned by its two human co-founders and core protocol engineers:

- **Young Crypton** ([`youngcrypton <goodyemegbue@gmail.com>`](https://github.com/youngcrypton)) — Lead Protocol Architect & Cryptographic Systems Designer  
  *Ownership*: Protocol conceptualization, Frequent Batch Auction (FBA) clearing mechanics, post-quantum lattice cryptography specification (NIST FIPS 204 & FIPS 203), operational constraint engineering, and final verification sign-off.
- **Damian** ([`Damian <Oludegbeopemipo@gmail.com>`](https://github.com/youngcrypton)) — Settlement & Smart Contract Infrastructure Engineer  
  *Ownership*: EVM settlement vault architecture (`OreVeilSettler.sol`), multi-asset escrow design, Merkle withdrawal proofs, gas economics, live Diana Testnet wallet management, and on-chain transaction authorization.

### 1.2 Engineering Approach: Human-Led Ownership, AI-Assisted Execution
OreVeil is a human-led protocol engineering project. **Young Crypton** and **Damian** own the architecture, security invariants, cryptography boundaries, on-chain custody, and final verification decisions. AI coding agents (**Google Antigravity & Gemini**) were used as an assisting engineering tool—for drafting typed Solidity/TypeScript modules, expanding negative-path test coverage, running audits, and organizing documentation under explicit human review.

The human team remained responsible for:
1. Defining the protocol architecture, cryptographic algorithms, and settlement invariants before implementation.
2. Enforcing operational rules (`GEMINI.md`) that require verifiable evidence (`VERIFIED FROM SOURCE`, `VERIFIED BY TEST`, `VERIFIED ON DIANA`) and forbid mocked cryptographic claims.
3. Inspecting code, reviewing security findings, and approving every architectural change.
4. Exclusive custody of testnet wallets, private keys, and authorization for every live Diana Testnet transaction.

---

## 2. The Operational Guardrail Protocol (`GEMINI.md`)

To prevent the common failure modes of AI-assisted engineering (e.g., hallucinated endpoints, unverified precompile stubs, or fabricated test claims), the human architects authored and enforced an internal engineering specification (`GEMINI.md`, kept out of the public repository alongside internal tracking notes):

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                       Human-Directed AI Agent Pipeline                      │
│                                                                             │
│  HUMAN ARCHITECTS (Young Crypton & Damian)                                  │
│  ┌────────────────────────────────────────────────────────────────────────┐ │
│  │ • Define Invariants (NIST FIPS 204/203, FBA, 7-Field Merkle Proofs)   │ │
│  │ • Enforce Operational Rules (Dual-Tier Testing, Human Signing Gates)  │ │
│  │ • Authorize Testnet Broadcasts & Review Git Commits                    │ │
│  └───────────────────────────────────┬────────────────────────────────────┘ │
│                                      │ Explicit Stage Specifications        │
│                                      ▼                                      │
│  AI AGENTIC WORKFLOW (Antigravity & Gemini)                                 │
│  ┌────────────────────────────────────────────────────────────────────────┐ │
│  │ 1. Conceptual Review (Explain underlying math & Diana network rules)   │ │
│  │ 2. Implementation Synthesis (Typed Solidity 0.8.24 & TypeScript)        │ │
│  │ 3. Dual-Tier Verification (Hardhat negative tests + live Diana RPC)     │ │
│  │ 4. Staticcall Simulation (Pre-flight rehearsals before gas expenditure) │ │
│  └───────────────────────────────────┬────────────────────────────────────┘ │
│                                      │ Code Proposals & Telemetry           │
│                                      ▼                                      │
│  MANDATORY HUMAN GATES                                                      │
│  ┌────────────────────────────────────────────────────────────────────────┐ │
│  │ • Wallet Private Keys: 100% human custody (Deployer: 0x7DE7d6CC...)    │ │
│  │ • Testnet Faucet Claims: Authorized manually via QoreChain Dashboard   │ │
│  │ • Git Commits: Strictly executed per human instruction & attribution   │ │
│  └────────────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 2.1 Core Operational Guardrails Imposed on the AI
1. **Dual-Tier Testing & Real Cryptography Standard (`GEMINI.md §6`)**:
   All cryptographic operations (`ML-DSA-87`, `ML-KEM-1024`, `ML-DSA-44`, `AES-256-GCM`) execute strictly against real cryptographic libraries (`@qorechain/qoresign`, `@noble/post-quantum`, `@qorechain/sdk`) — never mocked signature or encryption stubs. Local Hardhat mock harnesses (`contracts/test/`) are restricted exclusively to isolated EVM negative-revert unit tests (`chainId: 31337`), while all live network compatibility claims are proven directly against QoreChain Diana Testnet (`https://evm-testnet.qore.host`, `chainId: 9800`) with zero mocks.
2. **Mandatory Human Escrow & Signing Gate (`GEMINI.md §8`)**:
   Wallet private keys and live broadcast approvals remain under strict human control (Deployer: `0x7DE7d6CC73002f44A76334392555C9A4dDc0B561` / Cosmos: `qor10hnadnrnqqh5ffmrxsuj24wf5nwupdtp0zw8kt`). Every live transaction requires explicit pre-broadcast parameter disclosure and developer approval.
3. **Commit Attribution & Review Gate (`GEMINI.md §9`)**:
   Autonomous commits and pushes are strictly forbidden. Every commit is explicitly reviewed, approved, and attributed to its human author (`youngcrypton <goodyemegbue@gmail.com>` and `Damian1 <Oludegbeopemipo@gmail.com>`).
4. **Sub-Phase Execution Lifecycle (`GEMINI.md §8`)**:
   Work was strictly partitioned into discrete sub-phases following an incremental engineering loop:
   $$\text{Explain (Mental Model)} \longrightarrow \text{Task Prompt Contract} \longrightarrow \text{Test-Driven Build} \longrightarrow \text{Post-Audit Narrative} \longrightarrow \text{Human Commit Gate}$$

---

## 3. Comprehensive Chronological Build Journey (Phase 0 ➔ Phase 4)

The collaboration between the human architects and the AI agent covered the entire protocol lifecycle:

### Phase 0: Toolchain Foundation & Live Cryptographic Grounding
- **Human Contribution**:
  - Identified compiler bottleneck: classical Solidity compilers trigger "Stack too deep" when passing 4,627-byte post-quantum signatures and calldata. Directed the AI to configure Solidity `viaIR: true` with 200 optimizer runs.
  - Formulated the Diana consensus minimum gas floor requirement ($\ge 0.1\text{ uqor} = 100\text{ gwei}$).
- **AI Agent Execution**:
  - Calibrated `hardhat.config.ts` and authored `contracts/interfaces/IPQCVerifier.sol` matching precompile `0x0000000000000000000000000000000000000a01`.
  - Authored `test/sdk-connection.test.ts` (10 passing tests) proving live on-chain staticcall verification of 4,627-byte ML-DSA-87 signatures directly on Diana Testnet.

### Phase 1: Settlement Contracts & Merkle Withdrawal Engine (V1 ➔ V2)
- **Human Contribution**:
  - Architected the multi-asset settlement vault (`OreVeilSettler.sol`, active V2 at [`0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0`](https://explore.qore.network/address/0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0)) supporting native QOR (`address(0)`) and whitelisted ERC-20 tokens, block-hash-anchored deposit cutoffs, a `10.0 QOR` slashable sequencer bond, a `600s` fraud challenge window, and a `3,600s` liveness timeout.
  - Upgraded the withdrawal leaf to a 7-field V2 domain-separated Merkle leaf (`OREVEIL_WITHDRAWAL_V2`, `chainId`, `settlerAddress`, `batchId`, `withdrawalIndex`, `recipient`, `asset`, `amount`) to prevent cross-chain, cross-contract, and cross-asset replay.
  - Mandated strict `returnData.length == 32` verification on `0x...0a01` (`IPQCVerifier`) and 5-tuple status/PoP checks on `0x...0a02` (`IPQCStatus`).
- **AI Agent Execution**:
  - Implemented V2 `contracts/OreVeilSettler.sol` with on-chain fraud slashing (`challengeBatch` & `challengeStateTransition`), canonical V2 binary DA decoding (`sequencer/batchEncoding.ts`), and SQLite custody accounting (`sequencer/custodyStore.ts`, `sequencer/depositIngestor.ts`).

### Phase 2: 3-Algorithm Post-Quantum Separation, Canonical Inbox & FBA Engine
- **Human Contribution**:
  - Designed the discrete-time Frequent Batch Auction (FBA) clearing mechanism with uniform clearing prices ($p^*$) and exact `BigInt` integer pro-rata remainder allocation across 6–18 decimal pairs.
  - Specified explicit 3-algorithm cryptographic separation: **ML-KEM-1024 + AES-256-GCM** (order confidentiality), **ML-DSA-44 (`qledger-v1`)** (self-authenticating L2 trader order signatures alongside ML-DSA-87 & backward-compatible EIP-712 ECDSA), and **ML-DSA-87** (L1 batch commitments).
- **AI Agent Execution**:
  - Implemented `client/orderClient.ts` (including dual-source `VerifiedKemContext` and `deriveL2AddressFromMLDSA44`), `sequencer/orderInbox.ts` (canonical pre-batch L2 order inbox), `sequencer/matchingEngine.ts`, and `sequencer/batchSequencer.ts`.

### Phase 3: Live Diana V2 Lifecycle, QoreX 1.2.5 Guards & Portable Receipts
- **Human Contribution**:
  - Audited QoreX 1.2.5 `nativeOnly: false` scoped EVM authorization windows, verified staticcall rehearsals, and authorized every live V2 transaction on Diana Testnet.
- **AI Agent Execution**:
  - Implemented `scripts/lib/safetyGuards.ts`, `scripts/lib/deploymentGuards.ts`, `scripts/live-v2-lifecycle.ts`, `scripts/verify-settler-v2.ts`, and `scripts/verify-settlement-receipt.ts`.
  - Executed and verified the complete live V2 lifecycle on `0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0`:
    - **V2 Deployment (`#10845301`):** [`0x0aaccde6...`](https://explore.qore.network/tx/0x0aaccde6140f23f4004b518cd5a78df087859b96d84af3886dd9027ff7d3e45f), **Scoped EVM Window (`#10848748`):** [`790583A8...`](https://explore.qore.network/tx/790583A8FC691F450295D21DCE27A6965A87CF5DB5539556A602C6635106AA17), **Timing `600s/3600s` (`#10849471`):** [`0x96cd7550...`](https://explore.qore.network/tx/0x96cd75500fb0b0c7d56b606f7f8f91e19b42977ce4a8b42524578c2849c4c094), **Fee Vault (`#10849473`):** [`0xc152b5d2...`](https://explore.qore.network/tx/0xc152b5d21d57b1e03751e3eb2c18006b9694efabaa267eab479b4e779fa0a68a), **Sequencer Registration + `10.0 QOR` Bond (`#10849785`):** [`0xd8f68226...`](https://explore.qore.network/tx/0xd8f6822619f528c2de0d7b721f94b1c7f343dde3d311c4cf272422eea7c9dc92).
    - **Live V2 Deposit `#1` (`0.02 QOR`, `#10862493`):** [`0x9e07a7b7...`](https://explore.qore.network/tx/0x9e07a7b75ac81386ff1a28fc960f8c71ae981462395765afe5c22846cdada7d9).
    - **Live V2 Batch `#1` `settleBatch` (`4,627`B ML-DSA-87 via `0x...0a01`, `143`B V2 DA, `#10862739`):** [`0x5b691f9e...`](https://explore.qore.network/tx/0x5b691f9e7bd802318b4abc22e5dcfe7a0407bb1986670b699be2be4e1c9a074b).
    - **Live V2 7-Field Merkle Withdrawal (`0.01 QOR` after `720s >= 600s` wait, `#10863245`):** [`0x142b21df...`](https://explore.qore.network/tx/0x142b21df215894bbd0e6cb53fa3543e1c537407bef8e9b933b7695464b5b1bdc), with replay rejected via `WithdrawalAlreadyProcessed()` and exact `10.01 QOR` custody balance conserved.
    - *(Archived V1 receipts at `0xc6dCB457...` remain preserved in [`EVIDENCE.md`](EVIDENCE.md).)*

### Ecosystem Milestones: Badges, CBOM & MCP Integration
- **Cosmos AMM Pool Swap**: Authored `scripts/claim-swap-badge.ts` using `@qorechain/sdk` `amm.swapExactIn`, executing an on-chain swap in Diana Pool #2 (Block `#10484670`, Tx: [`660C8D14...`](https://explore.qore.network/tx/660C8D14A29D97358C235DBEB1BC2BE7FDCDACE25FD0E3B03A2101A585B8D415)).
- **Sequencer KEM Registry**: Registered the `1,568`-byte ML-KEM-1024 public key on Cosmos (`#10372805`, Tx: [`767C5941...`](https://explore.qore.network/tx/767C59413D80DA843CC11C2D81164267E0993625B93E70EAFF7D8BA21A4961B5)).
- **CycloneDX 1.6 CBOM**: Authored `scripts/generate-cbom.ts` via `@qorechain/qorescan` producing `cbom.json` across ML-DSA-87, ML-KEM-1024, ML-DSA-44 (`qledger-v1`), SHAKE-256, AES-256-GCM, and Keccak-256.
- **Model Context Protocol (MCP)**: Implemented `mcp/oreveil-server.ts` targeting active Diana V2 (`0x20451C81...`).

### Phase 4: CometBFT + MPT + SQLite Watchtower, Multi-Batch Orchestration & Formal Threat Model
- **Autonomous Watchtower (`watchtower/watcher.ts` & `watchtower/autoChallenger.ts`)**:
  - Verifies CometBFT `+2/3` validator quorum (`deployments/comet-checkpoint.json`) with canonical 14-field `Header.Hash()`, unbroken `parentHash` continuity, EVM `transactionsRoot` / `receiptsRoot` MPT proofs (including EIP-7702 Type `0x04` transactions verified at Diana block `#11018446`), Architecture A+ JSON-RPC batching, independent SQLite v2 custody replay, Diana v3.2.9 `pqc_evm_window_used` alerts, and durable `SIGNED_OUTBOX` fraud challenges.
  - The active Watchtower v2 daemon (`deployments/watchtower-v2.db`) verifies live Diana Batch `#1` with `integrityStatus: "HEALTHY_AND_VERIFIED"` (`0` gaps, `0` parent breaks, `0` fraud alerts) and passes read-only protocol-activity preflight (`VERIFIED_PROTOCOL_ACTIVITY_CATCHING_UP`, verified past `#11143535` while catching up through remaining empty historical blocks).
- **Sequential Multi-Batch Orchestrator & 5-Batch Local Validation (`Stages 7.5–7.8C`)**:
  - Implemented `scripts/lib/batch2Orchestrator.ts`, `scripts/orchestrate-batch2.ts`, and `test/integration/LocalFiveBatchValidation.test.ts` (`npm run local:batches1to5`) covering real sequential local `Batches 1–5` settlement on Hardhat EVM (`chainId: 31337`) plus fail-closed `Batches 2–6` orchestration (human approval gates, challenge-window waiting, dynamic Diana gas pricing with spending caps, evidence-based Watchtower protocol-activity readiness, and safe persisted-batch `--resume`). *(Only Batch `#1` has been executed live on Diana Testnet; live Diana `Batches 2–6` execution remains Planned pending human authorization of a fresh scoped EVM window.)*
- **Formal Threat Model (`THREAT_MODEL.md`)**:
  - Documents quantum resistance boundaries, precompile return-length guards, QoreX 1.2.5 window/key-rotation operational safeguards, FBA MEV scope, single-sequencer matching optimality boundaries, and trustless withdrawal invariants.

---

## 4. Quantitative Engineering Metrics & Evidence of Rigor

The results of this human-directed, AI-assisted engineering workflow are verifiable directly from repository tests and live Diana Testnet state:

| Engineering Dimension | Metric / Evidence | Verification Standard |
| :--- | :---: | :--- |
| **Fresh-Clone V2 Tests (`npm test`)** | **483 / 483 Passing** (0 Pending, 0 Failures) | 26 fresh-clone V2 Mocha/Chai suites including `LocalFiveBatchValidation` (`npm run build` = 0, zero keys) |
| **Operator & Dry-Run Suite (`npm run test:operator`)** | **73 / 73 Passing** (5 Operator Suites) | `PreflightCheck`, `WithdrawalTreePipeline`, `DryRunSimulation` (20/20 on live Diana V2), `Batch2Simulation` (6/6), `Batch2Orchestrator` (15/15) |
| **Testing Architecture** | **Dual-Tier (Hardhat + Live Diana)** | Real PQC libs everywhere; zero mocks on live Diana (`chainId: 9800`) |
| **Cryptographic Standards** | NIST FIPS 204 (ML-DSA-87/44) & FIPS 203 (ML-KEM-1024) | Verified via live Diana precompiles `0x...0a01` & `0x...0a02` |
| **Live Diana V2 Proofs** | **8 Mined V2 Txs + V2 Watchtower Audit** | `0x20451C81...` (`#10845301` ➔ `#10863245`), `9/9` verifier, `5/5` offline & `16/16` live receipt checks |
| **Supply Chain Security** | CycloneDX 1.6 CBOM | Automated audit via `@qorechain/qorescan` (`cbom.json`) |
| **AI Tooling Extension** | Official MCP Server | Implemented via `@qorechain/mcp` (`mcp/oreveil-server.ts`) |

---

## 5. Ecosystem Extension: The OreVeil MCP Toolchain for Autonomous Agents

Beyond using AI during development, OreVeil exposes a read-only verification interface for autonomous agents using the official Model Context Protocol (`@qorechain/mcp`). The JSON-RPC server ([`mcp/oreveil-server.ts`](mcp/oreveil-server.ts)) allows external agents to query and verify Diana V2 settlement state directly:

```json
{
  "tools": [
    {
      "name": "oreveil_get_rollup_status",
      "description": "Inspects live Diana L1 contract state (latestBatchId, latestStateRoot, vault balance in QOR, active block number, and precompile 0x...0a01 status)."
    },
    {
      "name": "oreveil_verify_withdrawal_proof",
      "description": "Verifies Merkle inclusion proofs against on-chain batch withdrawal roots with domain-separated leaf hashing and checks replay execution state."
    },
    {
      "name": "oreveil_get_pqc_keys",
      "description": "Returns active NIST FIPS 204 (ML-DSA-87) and NIST FIPS 203 (ML-KEM-1024) public parameters and precompile address mappings."
    },
    {
      "name": "oreveil_query_pool",
      "description": "Queries live Diana Cosmos AMM pool reserves (e.g. Pool #2 constant product liquidity)."
    }
  ]
}
```

- **Run Command**: `npm run mcp:server`
- **Verification Suite**: `test/unit/McpServer.test.ts` (18/18 passing tests)

---

## 6. Verification Instructions

Reviewers and jurors can independently verify the implementation using standard repository commands:

1. **Verify Live Diana V2 Deployment & Portable Settlement Receipt (Zero Gas, Zero Keys)**:
   ```bash
   npm run verify:v2
   npm run verify:receipt:offline
   npm run verify:receipt
   ```
2. **Run Full Fresh-Clone V2 Test Suite (`483` Passing, `0` Pending, Zero Private Keys) & Local 5-Batch Validation**:
   ```bash
   npm test
   npm run local:batches1to5
   ```
3. **Inspect Read-Only Multi-Batch Preflight & Watchtower Single-Pass Replay**:
   ```bash
   npm run batch2:orchestrate -- --check-only
   npm run watchtower:once
   ```
4. **Inspect the Model Context Protocol (MCP) Server & CycloneDX 1.6 CBOM**:
   ```bash
   npm run mcp:server
   npm run audit:cbom
   ```
5. **Inspect Live On-Chain Proofs**:
   Open [`EVIDENCE.md`](EVIDENCE.md) and cross-reference transaction hashes directly on the [QoreChain Diana Block Explorer](https://explore.qore.network).

---

*Authored by Young Crypton & Damian — Core Protocol Engineers & Sole Owners of OreVeil.*
