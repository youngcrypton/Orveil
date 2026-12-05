<div align="center">

<img src="assets/brand/oreveil-github-featured.png" alt="OreVeil — Post-Quantum Frequent Batch Auction Settlement on QoreChain Diana Testnet" width="100%" />

# OreVeil

**Post-Quantum Frequent Batch Auction (FBA) Execution & Optimistic Settlement Layer on QoreChain Diana Testnet**

[![Built on QoreChain](https://build.qorechain.io/badge/oreveil.svg)](https://build.qorechain.io/p/oreveil)
[![Diana Testnet](https://img.shields.io/badge/Diana%20Testnet-Chain%20ID%209800-059669?style=flat)](https://explore.qore.network/address/0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0)
[![Tests Passing](https://img.shields.io/badge/npm%20test-527%20Passing%20(28%20Suites)-16a34a?style=flat)](https://github.com/youngcrypton/Orveil)
[![NIST FIPS 204](https://img.shields.io/badge/FIPS%20204-ML--DSA--87%20%26%20ML--DSA--44-2563eb?style=flat)](https://csrc.nist.gov/pubs/fips/204/final)
[![NIST FIPS 203](https://img.shields.io/badge/FIPS%20203-ML--KEM--1024%20%2B%20AES--GCM-7c3aed?style=flat)](https://csrc.nist.gov/pubs/fips/203/final)
[![MCP Server](https://img.shields.io/badge/AI--Native-MCP%20Server-d97706?style=flat)](mcp/oreveil-server.ts)
[![License: MIT](https://img.shields.io/badge/License-MIT-475569?style=flat)](LICENSE)

</div>

---

**OreVeil** is an optimistic post-quantum Frequent Batch Auction (FBA) execution and settlement layer deployed on **QoreChain Diana Testnet (`chainId: 9800`)**. Rather than claiming a ZK validity rollup, OreVeil combines confidential off-chain order execution with canonical Layer 1 EVM calldata Data Availability, deterministic on-chain fraud proofs (`challengeBatch` / `challengeStateTransition`), and independent Watchtower verification. Trader orders are encrypted client-side with NIST FIPS 203 (**ML-KEM-1024** + **AES-256-GCM**) to protect order contents before matching, cleared off-chain at a single **Uniform Clearing Price ($p^*$)**, anchored on-chain via NIST FIPS 204 (**ML-DSA-87**) signatures verified by QoreChain's native EVM precompile `0x...0a01`, audited by an autonomous **CometBFT + MPT + SQLite Watchtower**, and exited permissionlessly via **7-field Merkle withdrawal proofs** after a mandatory `600s` fraud challenge window.

> **3-Algorithm Post-Quantum Separation:** On-chain L1 batch settlement (`settleBatch`) and QoreChain EVM authorization windows require **ML-DSA-87** (NIST FIPS 204, `0x...0a01` & `0x...0a02`); confidential order sealing uses **ML-KEM-1024 + AES-256-GCM** (NIST FIPS 203); L2 trader order authorization supports self-authenticating **ML-DSA-44** (`qledger-v1` via `deriveL2AddressFromMLDSA44` / `signOrderMLDSA44` / `requirePqOrderAuth=true`), **ML-DSA-87** (`signOrderMLDSA`), and backward-compatible **EIP-712 ECDSA**.

---

# Run OreVeil Locally

Everything in this section runs **locally and safely by default** — no `.env` file, no developer wallet, no private keys, and no live QoreChain Diana Testnet transactions are required or triggered.

### 1. Prerequisites
- **Node.js `>= 22.5.0`** (required for Node's built-in `node:sqlite`; verified on `v24.19.0`)
- **npm** (bundled with Node.js) and **Git**
- **No wallet, private key, or testnet tokens required.**

### 2. Clone, Install & Build
```bash
git clone https://github.com/youngcrypton/Orveil.git
cd Orveil
npm install
npm run build
```
*`npm run build` compiles `contracts/OreVeilSettler.sol` with Solidity `0.8.24` (`viaIR`), generates `typechain-types/`, and typechecks all TypeScript modules (`tsc --noEmit`). Always run `npm run build` before starting the local UI server.*

### 3. Environment Setup (Optional for Local Evaluation)
Local evaluation works out of the box with **zero `.env` configuration**. If you want to customize the local UI host/port or inspect available variables:
```bash
# macOS / Linux
cp .env.example .env

# Windows PowerShell
Copy-Item .env.example .env
```
*Leave `DEPLOYER_PRIVATE_KEY` commented out in `.env`. Private keys are only used by explicitly gated operator broadcast scripts (`demo:broadcast`, `withdraw:broadcast`, `batch2:orchestrate`) and are never required for local evaluation or read-only Diana verification.*

### 4. Start the Local Application (Read-Only Protocol UI & Crypto Sandbox)
```bash
npm run ui
```
Open **`http://127.0.0.1:4173`** in your browser.
- **What it runs:** Starts [`ui/server.ts`](ui/server.ts) serving the pre-built React verification console from `ui/public/` (`OREVEIL_UI_HOST=127.0.0.1`, `OREVEIL_UI_PORT=4173`).
- **Safety mode:** Strictly **read-only** (`READ_ONLY_PROTOCOL_UI`) — never signs or broadcasts transactions.
- **What you can inspect locally in the browser:**
  - **`01 Overview`:** Live Diana V2 vault custody accounting (`10.01 QOR = 10.0 QOR bond + 0.01 QOR liabilities`), `0x...0a02` ML-DSA-87 PoP parity, L1 deposit ingress, and read-only account lookup (`/api/overview`).
  - **`02 Batches & DA`:** On-chain batch commitments, local stored receipt DA payloads, challenge window status, and the L1 withdrawal execution ledger (`/api/batches`).
  - **`03 Receipt Verifier`:** Standalone offline (`5/5`) and live Diana L1 (`11/11`) verification of `oreveil-settlement-receipt-v1` JSON bundles, including custom JSON upload/paste (`/api/receipt/:batchId`, `POST /api/receipt/verify`).
  - **`04 Watchtower`:** Read-only CometBFT checkpoint verification, local Watchtower SQLite replay status (when present), Cosmos ML-KEM-1024 registry, QoreX EVM window diagnostics, and CycloneDX 1.6 CBOM inventory (`/api/watchtower`).
  - **`05 Order Sandbox` (Planned UI / Validated Preview Endpoints):** The React workspace intentionally renders a non-interactive placeholder card (`Planned / Preview Endpoints Only`) while its local-only preview API endpoints (`POST /api/sandbox/seal-preview` and `POST /api/sandbox/clear-preview`) are live on `ui/server.ts` with strict HTTP `400` input validation and typed schemas in [`ui/web/src/lib/api.ts`](ui/web/src/lib/api.ts).

### 5. Deploy the Contracts Locally (Hardhat EVM, `chainId: 31337`)
Run a self-contained local deployment on ephemeral Hardhat EVM:
```bash
npm run deploy:local
```
Or deploy against a persistent local Hardhat node in two terminals:
```bash
# Terminal 1: Start local Hardhat JSON-RPC node (http://127.0.0.1:8545)
npx hardhat node

# Terminal 2: Deploy OreVeilSettler V2 + MockERC20 (fUSD) + register local sequencer
npx hardhat run scripts/deploy-local.ts --network localhost
```
*Safety guarantee: [`scripts/deploy-local.ts`](scripts/deploy-local.ts) strictly refuses any `chainId !== 31337` and can never touch Diana Testnet. On Hardhat EVM (`31337`), local test-double relays are installed at `0x...0a01` and `0x...0a02` solely to emulate QoreChain's precompile interfaces; real NIST FIPS 204 (ML-DSA-87) and FIPS 203 (ML-KEM-1024) keys are generated locally.*

### 6. Run the Complete Local Protocol Demonstration (Batches 1–5)
```bash
npm run local:batches1to5
```
This runs [`test/integration/LocalFiveBatchValidation.test.ts`](test/integration/LocalFiveBatchValidation.test.ts) on local Hardhat EVM (`chainId: 31337`) using the real `OreVeilSettler.sol` contract, real ML-DSA-87/ML-KEM-1024/AES-256-GCM cryptographic libraries, real FBA matching, and real Watchtower replay across **5 consecutive batches**:
- Native (`QOR`) and ERC-20 (`fUSD`) deposits into L1 vault custody.
- Post-quantum order authentication (`ML-DSA`) and `ML-KEM-1024` + `AES-256-GCM` order sealing.
- Deterministic FBA uniform-price clearing ($p^*$) and canonical V2 binary DA payload encoding.
- `4,627`-byte `ML-DSA-87` batch signing, offline `pqVerify` verification, and `settleBatch` execution.
- Mandatory `600s` challenge-window enforcement (confirms premature settlement reverts with `ChallengeWindowActive`).
- 7-field Merkle withdrawal execution and duplicate replay rejection (`WithdrawalAlreadyProcessed` & `InvalidBatchId`).
- Portable settlement receipt generation + offline cryptographic verification and Watchtower replay across all 5 batches.

### 7. One-Command Complete Local Evaluation Suite
To build, run the 5-batch local protocol demonstration, verify the live Batch `#1` settlement receipt offline, and execute all 28 fresh-clone test suites in one command:
```bash
npm run verify:jury
```
*(Executes: `npm run build && npm run local:batches1to5 && npm run verify:receipt:offline && npm test` — zero `.env`, zero private keys, zero live transactions.)*

### 8. Run Individual Verification Suites & Operator Tools
```bash
# Full 28-suite fresh-clone test suite (527 tests; zero private keys)
npm test

# Local fraud-proof slashing & Watchtower auto-challenge acceptance suite (100% offline)
npm run test:acceptance

# Offline cryptographic verification of Diana Batch #1 portable settlement receipt (5/5 checks)
npm run verify:receipt:offline

# Generate & inspect CycloneDX 1.6 Cryptographic Bill of Materials (cbom.json)
npm run audit:cbom

# Start read-only Model Context Protocol (MCP) JSON-RPC server on stdio (Ctrl+C to exit)
npm run mcp:server
```
*(Read-only operator suites requiring `deployments/account-pqc-key.json` are grouped under `npm run test:operator` (4 suites, 58 tests) with broadcast-blocking guards; live broadcast suites remain isolated under `npm run test:live` and require explicit operator authorization.)*

### 9. Expected Successful Results
| Command | Scope | Expected Output |
| :--- | :--- | :--- |
| `npm run build` | Local compile & typecheck | Exit `0`, zero TypeScript or Solidity errors |
| `npm run deploy:local` | Local Hardhat (`31337`) | Prints deployed `OreVeilSettler V2`, `MockERC20 fUSD`, `status=1`, `bond=10.0 QOR`, `2592B` ML-DSA-87 & `1568B` ML-KEM-1024 keys |
| `npm run local:batches1to5` | Local Hardhat (`31337`) | Prints `CONSOLIDATED LOCAL 5-BATCH VALIDATION REPORT (Batches 1-5)` with `receiptValid: true` on all 5 batches, `1 passing` |
| `npm run verify:receipt:offline` | Offline crypto (`deployments/receipt-v2-batch1.json`) | `5/5 [PASS]` (`pqVerify`, V2 DA hash, 7-field Merkle proof) |
| `npm test` | 28 fresh-clone suites | `527 passing, 0 pending, 0 failing` *(offline deterministic + 2 read-only public Diana RPC suites)* |
| `npm run ui` | Local read-only web UI | `Read-only server listening at http://127.0.0.1:4173` (`GET /` returns `HTTP 200`) |

### 10. Common Setup Problems & Solutions
- **`Cannot find module 'node:sqlite'`:** Upgrade Node.js to **`>= 22.5.0`** (verify with `node -v`).
- **`Cannot find module '../typechain-types/...'` when starting `npm run ui`:** Run `npm run build` first so Hardhat generates `typechain-types/`.
- **`EADDRINUSE: address already in use 127.0.0.1:4173`:** Run on another port: `OREVEIL_UI_PORT=4180 npm run ui` (PowerShell: `$env:OREVEIL_UI_PORT="4180"; npm run ui`).
- **Offline / restricted-network environment:** If your machine cannot reach public Diana RPC (`https://evm-testnet.qore.host`), run the 100% offline verification commands directly: `npm run build`, `npm run deploy:local`, `npm run local:batches1to5`, `npm run test:acceptance`, and `npm run verify:receipt:offline`.

---

## Explore the OreVeil Interface

All screenshots below were captured directly from the real local OreVeil Settlement Console running at `http://127.0.0.1:4173` (`npm run ui`). The console operates strictly in read-only mode against **QoreChain Diana Testnet (`chainId: 9800`)**, the active V2 Settler (`0x20451C81...`), the stored Batch `#1` portable receipt (`deployments/receipt-v2-batch1.json`), and the local Watchtower SQLite database (`deployments/watchtower-v2.db`, when present locally).

### Custody & Settlement Overview (`01 Overview`)

<img src="assets/screenshots/oreveil-dashboard.png" alt="OreVeil Custody and Settlement Overview Dashboard" width="100%" />

Inspect live L1 vault solvency (`10.01 QOR = 10.0 QOR sequencer bond + 0.01 QOR user liabilities`, `0 wei discrepancy`), on-chain `0x...0a02` ML-DSA-87 key registration and Proof-of-Possession parity (`2,592 bytes`, Algorithm ID `1`), sequencer EVM/Bech32 identity, `DSA`/`KEM` key commitment hashes, L1 deposit ingress (`#0: 0.02 QOR` at Diana block `#10,862,493`), read-only account lookup, and locked governance parameters (`600s` challenge window, `3,600s` liveness timeout).

### Batches & Data Availability (`02 Batches & DA`)

<img src="assets/screenshots/oreveil-settlement.png" alt="OreVeil Batches and Data Availability Explorer" width="100%" />

<img src="assets/screenshots/oreveil-settlement-withdrawals.png" alt="OreVeil Batch 1 Technical Commitments and L1 Withdrawal Ledger" width="100%" />

Inspect on-chain `OreVeilSettler` V2 state roots and challenge-window status paired with decoded local receipt Data Availability metadata (`v2`, Epoch `#1`, `143 bytes`, `dataHash`, deposit cutoff block `#10,862,718`, `4,627`B ML-DSA-87 signature preview), followed by the **Withdrawal Execution Ledger** confirming Batch `#1` withdrawal `#0` (`0.01 QOR`, `Executed on L1`, linked to QoreScan tx `0x142b21...5b1bdc`).

### Portable Settlement Receipt Verifier (`03 Receipt Verifier`)

<img src="assets/screenshots/oreveil-receipt-verifier.png" alt="OreVeil Portable Settlement Receipt Verifier" width="100%" />

<img src="assets/screenshots/oreveil-receipt-checks.png" alt="OreVeil Offline and Live Diana L1 Receipt Verification Checks" width="100%" />

Load stored receipts by Batch ID or paste/upload a custom `oreveil-settlement-receipt-v1` JSON file to run either **Offline Only** checks (`5/5`: schema, field dimensions, canonical V2 DA hash, local FIPS 204 `pqVerify` on the `4,627`B ML-DSA-87 signature, and 7-field Merkle withdrawal proof) or **Offline + Live Diana L1** checks (`11/11` additional live L1 storage, `settleBatch` calldata parity, `0x...0a02` PQC registration, and withdrawal execution checks), accompanied by an explicit **Verification Limitations & Security Scope** disclosure.

### Watchtower Monitor & Cryptographic Inventory (`04 Watchtower`)

<img src="assets/screenshots/oreveil-watchtower.png" alt="OreVeil Watchtower Monitor and CometBFT Quorum Verification" width="100%" />

<img src="assets/screenshots/oreveil-watchtower-cbom.png" alt="OreVeil Watchtower Diagnostics and CycloneDX CBOM Inventory" width="100%" />

Inspect read-only Watchtower SQLite telemetry (`watchtower-v2.db` when present locally; on a fresh clone without a local Watchtower DB it cleanly displays `DB Unavailable` rather than fabricated metrics), pinned CometBFT Ed25519 checkpoint quorum verification (`comet-checkpoint.json`, `4` validators), verified block range, deposit/batch/withdrawal counts, `0` recorded fraud alerts, live Cosmos `mlkem1024` registry status, QoreX scoped EVM window diagnostics, and the 7-asset **CycloneDX 1.6 CBOM** inventory (`ML-DSA-87`, `ML-DSA-44`, `ML-KEM-1024`, `SHAKE-256`, `AES-256-GCM`, `Keccak-256`, plus classical `ECDSA-secp256k1` explicitly marked `quantumSafe: false`).

> **Workspace Availability Note:** Workspaces `01 Overview`, `02 Batches & DA`, `03 Receipt Verifier`, and `04 Watchtower` are live and interactive. Workspace `05 Order Sandbox` displays a `Planned / Preview Endpoints Only` placeholder card in the React UI while its validated preview API endpoints (`/api/sandbox/seal-preview`, `/api/sandbox/clear-preview`) are active in `ui/server.ts`.

---

# Verify OreVeil on QoreChain Diana Testnet

All live testnet verification below is **strictly read-only** — judges do **not** need a wallet, private keys, testnet QOR, or an EVM authorization window to independently verify OreVeil's on-chain proofs on **QoreChain Diana Testnet (`chainId: 9800`)**.

> **Local vs. Diana Testnet Scope:** Only **Batch `#1`** (deposit ➔ ML-DSA-87 `settleBatch` ➔ 7-field Merkle withdrawal) has been executed live on Diana Testnet. Sequential `Batches 1–5` (`npm run local:batches1to5`) is local Hardhat validation (`chainId: 31337`), and live Diana execution of `Batches 2–6` remains **Planned** pending operator authorization.

### 1. One-Command Read-Only Diana Verification (Zero Gas, Zero Keys)
```bash
npm run verify:diana:readonly
```
This runs two independent read-only scripts against live Diana Testnet (`https://evm-testnet.qore.host` & `https://api-testnet.qore.host`):
1. `npm run verify:v2` (**`9/9 [PASSED]`**) — verifies chain ID `9800`, value-verified executable runtime bytecode (`19,808`B, matching constructor immutables) and CBOR metadata (`53`B, `solc=0.8.24`) at `0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0`, locked `600s` challenge window / `3600s` liveness timeout, trusted fee vault, `10.0 QOR` bond, live `0x...0a02` ML-DSA-87 key & PoP parity, and live Cosmos `mlkem1024` registry hash.
2. `npm run verify:receipt` (**`16/16 [PASS]`**) — verifies [`deployments/receipt-v2-batch1.json`](deployments/receipt-v2-batch1.json) offline AND against live Diana L1 contract storage, tx receipt, `BatchSettled` logs, and `executedWithdrawals` state.

Additional read-only Diana commands:
```bash
# Isolated bounded Watchtower sync pass (no keys required; never touches deployments/watchtower-v2.db)
npm run watchtower:once -- --db ./tmp-watchtower.db --chunk-size 100 --max-anchor-chunks 1 --max-chunks 1

# Operator-only Batches 2-6 readiness & Watchtower preflight check (read-only; NEVER broadcasts)
# Precondition: requires local sequencer key deployments/account-pqc-key.json and local Watchtower DB
# (clean clones without deployments/watchtower-v2.db or deployments/account-pqc-key.json fail closed returning Overall Status: BLOCKED [WATCHTOWER_UNAVAILABLE / V2_KEY_MISSING] with zero broadcasts)
npm run batch2:orchestrate -- --check-only
```
In **QoreX 1.2.5 Developer Mode** (Settings on mobile, or 7-tap version in extension), you can also inspect `0x7DE7d6CC73002f44A76334392555C9A4dDc0B561` in the **PQC Inspector**, the V2-scoped `nativeOnly: false` window in the **EVM Window Inspector**, and Batch `#1` (`0x5b691f9e...`) & Withdrawal (`0x142b21df...`) in the **Transaction / Hybrid Inspector**.

### 2. Verified Live Diana Testnet Evidence Ledger (`OreVeilSettler` V2)

- **Active V2 Contract:** [`0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0`](https://explore.qore.network/address/0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0) ([`deployments/diana-v2.json`](deployments/diana-v2.json))
- **Network:** QoreChain Diana Testnet (`chainId: 9800`, Cosmos `qorechain-diana`, Explorer: [https://explore.qore.network](https://explore.qore.network))
- **Native Precompiles:** `0x0000000000000000000000000000000000000a01` (ML-DSA-87 Verifier) & `0x0000000000000000000000000000000000000a02` (PQC Key Status)

| Operation | Parameters / On-Chain Result | Diana Block | Mined Transaction Receipt |
| :--- | :--- | :---: | :--- |
| **V2 Settler Deployment** | `0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0` (`4,445,688` gas) | `#10845301` | [`0x0aaccde6140f23f4004b518cd5a78df087859b96d84af3886dd9027ff7d3e45f`](https://explore.qore.network/tx/0x0aaccde6140f23f4004b518cd5a78df087859b96d84af3886dd9027ff7d3e45f) |
| **Scoped EVM Window** | V2-only `allowedTargets`, `nativeOnly: false` | `#10848748` | [`790583A8FC691F450295D21DCE27A6965A87CF5DB5539556A602C6635106AA17`](https://explore.qore.network/tx/790583A8FC691F450295D21DCE27A6965A87CF5DB5539556A602C6635106AA17) |
| **Timing Configuration** | `challengeWindow = 600s`, `livenessTimeout = 3600s` (locked) | `#10849471` | [`0x96cd75500fb0b0c7d56b606f7f8f91e19b42977ce4a8b42527578c2849c4c094`](https://explore.qore.network/tx/0x96cd75500fb0b0c7d56b606f7f8f91e19b42977ce4a8b42527578c2849c4c094) |
| **Trusted Fee Vault** | `0x7DE7d6CC73002f44A76334392555C9A4dDc0B561` (locked) | `#10849473` | [`0xc152b5d21d57b1e03751e3eb2c18006b9694efabaa267eab479b4e779fa0a68a`](https://explore.qore.network/tx/0xc152b5d21d57b1e03751e3eb2c18006b9694efabaa267eab479b4e779fa0a68a) |
| **Sequencer Registration** | `10.0 QOR` slashable bond + `0x...0a02` PQC parity | `#10849785` | [`0xd8f6822619f528c2de0d7b721f94b1c7f343dde3d311c4cf272422eea7c9dc92`](https://explore.qore.network/tx/0xd8f6822619f528c2de0d7b721f94b1c7f343dde3d311c4cf272422eea7c9dc92) |
| **Live Deposit #1** | `depositNative()` (`0.02 QOR` L1 custody, `184,609` gas) | `#10862493` | [`0x9e07a7b75ac81386ff1a28fc960f8c71ae981462395765afe5c22846cdada7d9`](https://explore.qore.network/tx/0x9e07a7b75ac81386ff1a28fc960f8c71ae981462395765afe5c22846cdada7d9) |
| **Live Batch #1 Settlement** | `settleBatch()` (`4,627`B ML-DSA-87 via `0x...0a01`, `143`B DA) | `#10862739` | [`0x5b691f9e7bd802318b4abc22e5dcfe7a0407bb1986670b699be2be4e1c9a074b`](https://explore.qore.network/tx/0x5b691f9e7bd802318b4abc22e5dcfe7a0407bb1986670b699be2be4e1c9a074b) |
| **Live Merkle Withdrawal** | `executeWithdrawal()` (`0.01 QOR`, `720s >= 600s` wait, 7-field leaf) | `#10863245` | [`0x142b21df215894bbd0e6cb53fa3543e1c537407bef8e9b933b7695464b5b1bdc`](https://explore.qore.network/tx/0x142b21df215894bbd0e6cb53fa3543e1c537407bef8e9b933b7695464b5b1bdc) |
| **Live Watchtower Audit (V2 Daemon)** | Active v2 CometBFT + MPT + EIP-7702 + SQLite daemon (`HEALTHY_AND_VERIFIED`, Batch `#1` verified, `0` gaps, `0` parent breaks, `0` fraud alerts; catching up through empty blocks) | `#11155035+` | Read-only preflight `VERIFIED_PROTOCOL_ACTIVITY_CATCHING_UP` (`onchainBatchId=1`, `wtBatchId=1`) |
| **Sequencer KEM Registry** | ML-KEM-1024 Public Key (`1,568`B) registered on Cosmos | `#10372805` | [`767C59413D80DA843CC11C2D81164267E0993625B93E70EAFF7D8BA21A4961B5`](https://explore.qore.network/tx/767C59413D80DA843CC11C2D81164267E0993625B93E70EAFF7D8BA21A4961B5) |
| **Cosmos AMM Pool #2 Swap** | `1000 uqor` -> `fUSD` via `/qorechain.amm.v1.MsgSwapExactIn` | `#10484670` | [`660C8D14A29D97358C235DBEB1BC2BE7FDCDACE25FD0E3B03A2101A585B8D415`](https://explore.qore.network/tx/660C8D14A29D97358C235DBEB1BC2BE7FDCDACE25FD0E3B03A2101A585B8D415) |

*Full gas breakdowns, architectural scope disclosures, and archived V1 historical receipts (`0xc6dCB457...`) are documented in [`EVIDENCE.md`](EVIDENCE.md).*

---

## Core Protocol Capabilities & Verification Matrix

Every protocol capability below can be verified independently on a fresh clone with **zero `.env` configuration and zero private keys** across all 28 active fresh-clone V2 suites under `npm test`:

| # | Protocol Capability | Implementation Module | On-Chain Proof / Verified Invariant | Executable Test / Verification Command |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **ML-KEM-1024 Confidential Order Sealing & Key Rotation** | [`client/orderClient.ts`](client/orderClient.ts) (`VerifiedKemContext`, `SequencerKemKeyRing`) | `1,568`B Kyber ciphertext + AES-256-GCM AAD; Cosmos KEM Registry (`#10372805`): [`767C5941...`](https://explore.qore.network/tx/767C59413D80DA843CC11C2D81164267E0993625B93E70EAFF7D8BA21A4961B5) | `npx hardhat test test/unit/OrderSealing.test.ts test/unit/KemRegistryVerification.test.ts` |
| **2** | **3-Algorithm Order Auth (`ML-DSA-44` / `87` / `ECDSA`) & Canonical Inbox** | [`client/orderClient.ts`](client/orderClient.ts)<br>[`sequencer/orderInbox.ts`](sequencer/orderInbox.ts) | Self-authenticating `qledger-v1` ML-DSA-44 (`1,312`B pk / `2,420`B sig) + monotonic SQLite pre-batch inbox root & replay guards | `npx hardhat test test/unit/WorkshopExtensions.test.ts` |
| **3** | **Deterministic FBA Uniform-Price Clearing & 500-Order Fuzzing** | [`sequencer/matchingEngine.ts`](sequencer/matchingEngine.ts)<br>[`test/helpers/referenceMatcher.ts`](test/helpers/referenceMatcher.ts) | Uniform clearing price ($p^*$), BCS decoupled marginal rationing, Hamilton-Hare multi-decimal zero-wei conservation | `npx hardhat test test/unit/MatchingEngine.test.ts test/unit/FuzzChaosEngine.test.ts` |
| **4** | **Canonical L1 Calldata DA, Custody Ledger & `N=256` Gas Benchmarks** | [`sequencer/batchEncoding.ts`](sequencer/batchEncoding.ts)<br>[`sequencer/custodyStore.ts`](sequencer/custodyStore.ts)<br>[`sequencer/depositIngestor.ts`](sequencer/depositIngestor.ts) | Deterministic binary V2 DA encoding, blockhash deposit cutoffs, `N=256` worst-case gas `4.27M` (`85.8%` below SDK cap) | `npx hardhat test test/unit/BatchEncoding.test.ts test/unit/Stage6CustodyAccounting.test.ts test/unit/Stage6DepositIngestion.test.ts test/unit/GasCapacityBenchmark.test.ts` |
| **5** | **ML-DSA-87 Quantum Batch Settlement (`0x...0a01` & `0x...0a02`)** | [`sequencer/batchSequencer.ts`](sequencer/batchSequencer.ts)<br>[`contracts/OreVeilSettler.sol`](contracts/OreVeilSettler.sol)<br>[`scripts/lib/offchainPipeline.ts`](scripts/lib/offchainPipeline.ts) | `4,627`B FIPS 204 sig verified on Diana L1 (`#10862739`): [`0x5b691f9e...`](https://explore.qore.network/tx/0x5b691f9e7bd802318b4abc22e5dcfe7a0407bb1986670b699be2be4e1c9a074b) + `10.0 QOR` bond | `npm run verify:v2`<br>`npx hardhat test test/unit/OreVeilSettler.test.ts test/unit/BatchSequencer.test.ts test/unit/OffchainPipeline.test.ts` |
| **6** | **Permissionless 7-Field Merkle Withdrawals & Custody Safety** | [`contracts/OreVeilSettler.sol`](contracts/OreVeilSettler.sol)<br>[`scripts/lib/withdrawalTreePipeline.ts`](scripts/lib/withdrawalTreePipeline.ts) | `600s` challenge window + 7-field leaf proof + replay block; live withdrawal (`#10863245`): [`0x142b21df...`](https://explore.qore.network/tx/0x142b21df215894bbd0e6cb53fa3543e1c537407bef8e9b933b7695464b5b1bdc) | `npx hardhat test test/integration/V2EndToEnd.test.ts test/unit/Stage6CustodySafety.test.ts` |
| **7** | **Portable Settlement Receipts & Standalone Verifier** | [`scripts/lib/settlementReceipt.ts`](scripts/lib/settlementReceipt.ts)<br>[`scripts/verify-settlement-receipt.ts`](scripts/verify-settlement-receipt.ts) | [`deployments/receipt-v2-batch1.json`](deployments/receipt-v2-batch1.json): `5/5` offline (`pqVerify`, DA, Merkle) & `16/16` live Diana L1 checks | `npm run verify:receipt:offline`<br>`npm run verify:receipt` |
| **8** | **CometBFT + MPT + SQLite Watchtower (EIP-7702 & Arch A+)** | [`watchtower/watcher.ts`](watchtower/watcher.ts)<br>[`deployments/comet-checkpoint.json`](deployments/comet-checkpoint.json) | Canonical 14-field CometBFT `Header.Hash()`, EIP-7702 MPT verification (`#11018446`), Architecture A+ batching, `parentHash` chain, SQLite v2 ledger (`HEALTHY_AND_VERIFIED`, `0` gaps/alerts) | `npm run watchtower:once`<br>`npx hardhat test test/unit/Watchtower.test.ts test/unit/WatchtowerBoundedSync.test.ts test/unit/WatchtowerHardening.test.ts` |
| **9** | **On-Chain Fraud Slashing & Durable `SIGNED_OUTBOX` Recovery** | [`contracts/OreVeilSettler.sol`](contracts/OreVeilSettler.sol)<br>[`watchtower/autoChallenger.ts`](watchtower/autoChallenger.ts) | `challengeBatch` (Reasons `1–5`) & `challengeStateTransition` (Reasons `6–7`) slash `10.0 QOR` bond (`50%` reward / `50%` burn) | `npm run test:acceptance`<br>`npx hardhat test test/unit/WatchtowerAutoChallenge.test.ts` |
| **10** | **Multi-Batch Orchestrator, 5-Batch Local Validation & QoreX Guards** | [`scripts/lib/batch2Orchestrator.ts`](scripts/lib/batch2Orchestrator.ts)<br>[`scripts/orchestrate-batch2.ts`](scripts/orchestrate-batch2.ts)<br>[`scripts/lib/safetyGuards.ts`](scripts/lib/safetyGuards.ts) | Real local 5-batch lifecycle (`Batches 1–5`), fail-closed `Batches 2–6` orchestrator with parameter-bound approval gates, dynamic gas & spending caps, protocol-activity Watchtower readiness, and safe `--resume` | `npm run local:batches1to5`<br>`npm run batch2:orchestrate -- --check-only`<br>`npm run test:operator` |
| **11** | **Read-Only Local Protocol UI, MCP Server & Cosmos AMM** | [`ui/server.ts`](ui/server.ts)<br>[`mcp/oreveil-server.ts`](mcp/oreveil-server.ts)<br>[`scripts/claim-swap-badge.ts`](scripts/claim-swap-badge.ts) | Local web console (`http://127.0.0.1:4173`), 4 live Diana MCP tools (`@qorechain/mcp`), and live Cosmos Pool #2 swap (`#10484670`) | `npm run ui`<br>`npx hardhat test test/unit/UiServer.test.ts test/unit/McpServer.test.ts` |
| **12** | **Formal Post-Quantum Threat Model & CycloneDX 1.6 CBOM** | [`THREAT_MODEL.md`](THREAT_MODEL.md)<br>[`cbom.json`](cbom.json)<br>[`scripts/generate-cbom.ts`](scripts/generate-cbom.ts) | Shor resistance proof, precompile empty-return guard, MEV & slashing boundaries, certified `@qorechain/qorescan` CBOM | `npm run audit:cbom`<br>`npx hardhat test test/unit/CbomAudit.test.ts` |

*Read-only operator suites (`PreflightCheck.test.ts`, `WithdrawalTreePipeline.test.ts`, `DryRunSimulation.test.ts`, `Batch2Simulation.test.ts`) are grouped under `npm run test:operator` (4 suites, 58 passing); `Batch2Orchestrator.test.ts` runs in clean-clone `npm test`, and live-key broadcast suites remain isolated under `npm run test:live`.*

---

## System Architecture & Cryptographic Flow

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                OreVeil Optimistic FBA Settlement Architecture               │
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
- **Security Boundaries:** See [`THREAT_MODEL.md`](THREAT_MODEL.md) for the formal Shor's algorithm proof, precompile empty-return guard (`returnData.length == 32`), MEV scope, QoreX 1.2.5 operational safeguards, and explicit single-sequencer trust assumptions (including matching optimality over sealed orders not being ZK-proven on-chain).

---

## Project Structure

```
oreveil/
├── assets/
│   ├── brand/
│   │   ├── oreveil-github-featured.png   # 1280x640 GitHub featured hero image
│   │   ├── oreveil-banner.jpg            # Wide brand banner artwork
│   │   └── oreveil-logo-only.jpg         # Official OreVeil emblem logo
│   └── screenshots/                      # Real localhost UI screenshots (http://127.0.0.1:4173)
├── .env.example                      # Environment template targeting active V2 (0x20451C81...)
├── README.md                         # Protocol documentation, roadmap & verification hub
├── ARCHITECTURE.md                   # Approved protocol architecture & Stage 1–7.8C spec
├── EVIDENCE.md                       # Live Diana V2 receipts, gas benchmarks & V1 appendix
├── THREAT_MODEL.md                   # Formal post-quantum threat model & mitigation matrix
├── AI_USAGE.md                       # Human ownership & AI-assisted engineering disclosure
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
│   ├── watcher.ts                    # CometBFT + MPT (EIP-7702) + Arch A+ SQLite state replayer
│   └── autoChallenger.ts             # Durable SQLite SIGNED_OUTBOX fraud-challenge submitter
├── scripts/
│   ├── deploy-local.ts               # Local-only Hardhat deployment helper (strictly chainId 31337)
│   ├── verify-settler-v2.ts          # Read-only 9-check live Diana V2 verifier (zero private keys)
│   ├── verify-settlement-receipt.ts  # Offline (5/5) & on-chain (16/16) settlement receipt verifier
│   ├── pin-comet-checkpoint.ts       # Fetches & pins live Diana CometBFT validator checkpoint
│   ├── orchestrate-batch2.ts         # Fail-closed Batches 2–6 live orchestrator & check-only CLI
│   ├── live-v2-lifecycle.ts          # Custody-backed V2 deposit -> settleBatch -> withdrawal runner
│   ├── generate-cbom.ts              # Automated CycloneDX 1.6 CBOM generator via @qorechain/qorescan
│   └── lib/                          # batch2Orchestrator, safetyGuards, FBA pipeline & receipt builder
├── ui/
│   ├── server.ts                     # Read-only local Protocol Verification Console (http://127.0.0.1:4173)
│   ├── public/                       # Pre-built React console bundle served by ui/server.ts
│   └── web/                          # React + Vite frontend source
└── test/
    ├── helpers/                      # Cleanroom FBA reference matcher & deterministic test vectors
    ├── integration/                  # V2EndToEnd, LocalAcceptance, LocalFiveBatchValidation & live suites
    └── unit/                         # Modular unit suites (25 unit + 3 integration = 28 fresh-clone suites in npm test; 4 in test:operator)
```

---

## Roadmap

OreVeil separates its **Current Development & Hackathon Execution Roadmap** from its **Long-Term Protocol Roadmap**. Every item carries an explicit status (`Completed`, `In Progress`, `Planned`, or `Long-Term`) and distinguishes local/operator test verification from live QoreChain Diana Testnet execution.

### Current Development & Hackathon Execution Roadmap

| Workstream | Status | Verification Scope | Current Evidence & Boundaries |
| :--- | :---: | :--- | :--- |
| **Core Protocol, PQC Primitives & FBA Engine** | `Completed` | Local Tests & Live Diana Primitives | NIST FIPS 203 ML-KEM-1024 + AES-256-GCM sealing, ML-DSA-44/87/ECDSA order auth, FBA clearing ($p^*$), V2 DA calldata, fraud slashing (`Reasons 1–7`, `<= 256` accounts), 6-asset CBOM, and MCP server (`npm test`: `527/527` passing across `28` clean-clone suites). |
| **Live Diana Testnet V2 Deployment & Batch `#1` Lifecycle** | `Completed` | Live Diana Testnet (`chainId: 9800`) | Active V2 settler `0x20451C81...` (`9/9 [PASSED]` via `npm run verify:v2`), Cosmos ML-KEM-1024 registry (`#10372805`), live Batch `#1` deposit (`#10862493`) ➔ ML-DSA-87 `settleBatch` (`#10862739`) ➔ 7-field Merkle withdrawal (`#10863245`), portable receipt (`5/5` offline, `16/16` live Diana), and Cosmos AMM Pool #2 swap (`#10484670`). |
| **Local Sequential 5-Batch Validation (`Batches 1–5`)** | `Completed` | Local Hardhat Integration (`chainId: 31337`) | Real sequential `Batches 1–5` settlement, state-root chaining, multi-asset custody/liability/feeVault/Watchtower conservation invariants, duplicate protection, and `--resume` recovery verified locally via `npm run local:batches1to5`. *(Local validation only — not live Diana settlements.)* |
| **Multi-Batch Orchestrator (`Batches 2–6`) & Operator Dry-Runs** | `Completed` | Operator Tests & Read-Only Diana Preflight | Fail-closed orchestrator (`scripts/orchestrate-batch2.ts`), human approval gates, dynamic gas & spending caps, deterministic verified deposit cutoffs, and Stage 7.8A protocol-activity Watchtower readiness verified (`npm run test:operator`: `58/58` passing across `4` guarded suites; `npm run batch2:orchestrate -- --check-only` returns `CHECK_ONLY_COMPLETE` when operator key & Watchtower DB are present). |
| **Phase 1 — Technical Readiness & Documentation Audit** | `Completed` | Repository & Read-Only Diana Checks | Value-verified V2 bytecode checks, clean-clone & operator suite separation, CBOM/doc alignment, GitHub featured asset, and read-only safety validation across `README.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `EVIDENCE.md`, and `AI_USAGE.md`. |
| **Watchtower Historical Tail Catch-Up** | `In Progress` | Live Diana Testnet (Read-Only Daemon) | Persistent v2 Watchtower daemon (`deployments/watchtower-v2.db`, or isolated custom SQLite via `--db <path>`) has verified on-chain OreVeil V2 protocol activity through Batch `#1` (`VERIFIED_PROTOCOL_ACTIVITY_CATCHING_UP`, `HEALTHY_AND_VERIFIED`, `0` gaps/breaks/alerts) and continues syncing remaining empty historical blocks toward the Diana chain tip. |
| **Operator-Gated Live Diana Multi-Batch Execution (`Batches 2–6`)** | `Planned` | Live Diana Testnet (Pending Human Approval) | Only Batch `#1` has been settled live on Diana Testnet. Live execution of Batches 2–6 requires explicit human authorization to open a fresh scoped Diana EVM window and approve deposits and settlements. |
| **Phase 2 — Frontend Verification Console (`ui/`)** | `Completed` | Local Read-Only Console (`127.0.0.1:4173`) | Read-only React + Vite + TypeScript settlement console implementing Workspaces `01 Overview`, `02 Batches & DA`, `03 Receipt Verifier`, and `04 Watchtower` against live Diana V2 state and local receipts (`05 Order Sandbox` UI shows `Planned / Preview Endpoints Only` placeholder while validated preview API endpoints live on `ui/server.ts`). |
| **Phase 3 — Technical Demonstration Video (Remotion)** | `In Progress` | Remotion 1080p 2:30 Walkthrough | Programmatic Remotion demonstration video built directly around real local OreVeil UI captures, live Diana V2 proofs, and reproducible local verification commands. |

---

### Long-Term Protocol Roadmap

The following four milestones define OreVeil's post-hackathon development path beyond the immediate hackathon execution deliverables above:

#### 1. Developer Adoption and Ecosystem Expansion
- **Status:** `Long-Term`
- **Focus:** Developer documentation, onboarding guides, integration examples, SDK improvements, developer tooling (including MCP and receipt verification utilities), and potential QoreChain ecosystem collaborations.
- **Expected Outcome:** External developers can understand OreVeil, explore supported workflows, and evaluate opportunities to integrate with the protocol.

#### 2. Independent Security Validation and Cryptographic Assurance
- **Status:** `Long-Term`
- **Focus:** Independent third-party smart contract security reviews, ML-DSA implementation assessment, ML-KEM key management, withdrawal verification, replay protection, settlement integrity, sequencer trust assumptions (including uniform-price matching optimality over sealed orders), and Watchtower verification guarantees. *(No independent external security audit or formal verification has been completed to date.)*
- **Expected Outcome:** A transparent security posture supported by independent assessments, reproducible evidence, and documented limitations.

#### 3. Protocol Standardisation and Infrastructure Integration
- **Status:** `Long-Term`
- **Focus:** Consistent protocol interfaces, reusable integration components, cross-layer interoperability, infrastructure connections, and practical integration requirements across settlement, DA encoding, receipts, and Watchtower tooling. *(No external partnerships or third-party integrations are claimed or pre-committed.)*
- **Expected Outcome:** A more reusable protocol architecture that external developers and infrastructure teams can evaluate and build around.

#### 4. Mainnet Readiness and Long-Term Development
- **Status:** `Long-Term`
- **Focus:** Operational reliability, key management (including PQC multisig administration and multi-sequencer / threshold decryption paths), economic sustainability, scalability beyond the current `MAX_CHALLENGEABLE_ACCOUNTS = 256` optimistic proof bound, failure recovery, remediation of independent security findings, and controlled deployment requirements.
- **Expected Outcome:** A documented, evidence-based path towards production readiness, with critical requirements satisfied before any mainnet deployment.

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
