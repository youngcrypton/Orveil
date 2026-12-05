# OreVeil Protocol: Diana Testnet Cryptographic Evidence Ledger (`EVIDENCE.md`)

This document records cryptographically verifiable transaction receipts, block numbers, precompile execution proofs, and automated verification results for **OreVeil V2** on **QoreChain Diana Testnet (`chainId: 9800`, Cosmos `qorechain-diana`)**.

> [!IMPORTANT]
> **Active V2 vs. Archived V1 Contract Scope:**
> - **Active V2 Settler (`OreVeilSettler.sol` V2):** [`0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0`](https://explore.qore.network/address/0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0) (`deployments/diana-v2.json`). All primary submission proofs below target this active V2 contract.
> - **Archived V1 Settler:** [`0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44`](https://explore.qore.network/address/0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44) (`deployments/diana.json`). Preserved in Section 6 (Appendix) for historical continuity.

---

## 1. Active OreVeil V2 Live Diana Deployment & Lifecycle Proofs (`VERIFIED ON DIANA`)

- **Active V2 Contract:** [`0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0`](https://explore.qore.network/address/0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0) (`deployments/diana-v2.json`)
- **Deployer / Owner / Sequencer / FeeVault / Refund Address:** `0x7DE7d6CC73002f44A76334392555C9A4dDc0B561` (`qor10hnadnrnqqh5ffmrxsuj24wf5nwupdtp0zw8kt`)
- **Read-Only Post-Deployment Verifier (`npm run verify:v2`):** **`9/9 [PASSED]`** on live Diana (`chainId: 9800`, zero private keys required).

### 1.1 V2 Contract Deployment, Window & Sequencer Registration

| Step | Operation | Diana Block | Gas Used | Verified Transaction Hash |
|---|---|---:|---:|---|
| 1 | Unscoped EVM Window (Pre-Deploy) | `#10844430` | — | [`5EE474655A9DB3C59D15A1B5F3196B5A3B2CA14E544C1BD234D09A091DB5C285`](https://explore.qore.network/tx/5EE474655A9DB3C59D15A1B5F3196B5A3B2CA14E544C1BD234D09A091DB5C285) |
| 2 | Deploy `OreVeilSettler` V2 | `#10845301` | `4,445,688` | [`0x0aaccde6140f23f4004b518cd5a78df087859b96d84af3886dd9027ff7d3e45f`](https://explore.qore.network/tx/0x0aaccde6140f23f4004b518cd5a78df087859b96d84af3886dd9027ff7d3e45f) |
| 3 | V2-Scoped EVM Window (`nativeOnly: false`, `allowedTargets: [V2]`) | `#10848748` | — | [`790583A8FC691F450295D21DCE27A6965A87CF5DB5539556A602C6635106AA17`](https://explore.qore.network/tx/790583A8FC691F450295D21DCE27A6965A87CF5DB5539556A602C6635106AA17) |
| 4a | `setTimingParameters(600, 3600)` | `#10849471` | `34,510` | [`0x96cd75500fb0b0c7d56b606f7f8f91e19b42977ce4a8b42524578c2849c4c094`](https://explore.qore.network/tx/0x96cd75500fb0b0c7d56b606f7f8f91e19b42977ce4a8b42524578c2849c4c094) |
| 4b | `setTrustedFeeVault(0x7DE7d6CC...)` | `#10849473` | `49,278` | [`0xc152b5d21d57b1e03751e3eb2c18006b9694efabaa267eab479b4e779fa0a68a`](https://explore.qore.network/tx/0xc152b5d21d57b1e03751e3eb2c18006b9694efabaa267eab479b4e779fa0a68a) |
| 5 | `registerSequencer` (`10.0 QOR` bond + `0x...0a02` PQC parity) | `#10849785` | `2,016,924` | [`0xd8f6822619f528c2de0d7b721f94b1c7f343dde3d311c4cf272422eea7c9dc92`](https://explore.qore.network/tx/0xd8f6822619f528c2de0d7b721f94b1c7f343dde3d311c4cf272422eea7c9dc92) |

### 1.2 Live V2 End-to-End Custody Lifecycle (Deposit ➔ ML-DSA-87 Settle ➔ 600s Wait ➔ Withdrawal)

- **V2 Live Deposit (`depositNative`, `0.02 QOR`):**
  - Tx Hash: [`0x9e07a7b75ac81386ff1a28fc960f8c71ae981462395765afe5c22846cdada7d9`](https://explore.qore.network/tx/0x9e07a7b75ac81386ff1a28fc960f8c71ae981462395765afe5c22846cdada7d9)
  - Block: `#10862493` (`0xe0e83f42b07a6bfa2b82c5bb01232cc6b9c1476270913ee0bc1cb4f75c16ca0b`), `status: 1`, `gasUsed: 184,609`, `effectiveGasPrice: 126.5625 gwei`, `fee: 0.0233645765625 QOR`
  - Event: `Deposited(0x7DE7d6CC73002f44A76334392555C9A4dDc0B561, 0x0, 20000000000000000)`
- **V2 Live Batch `#1` Settlement (`settleBatch`, ML-DSA-87 via `0x...0a01`):**
  - Tx Hash: [`0x5b691f9e7bd802318b4abc22e5dcfe7a0407bb1986670b699be2be4e1c9a074b`](https://explore.qore.network/tx/0x5b691f9e7bd802318b4abc22e5dcfe7a0407bb1986670b699be2be4e1c9a074b)
  - Block: `#10862739` (`0x05ade3f6d1409faa8583e1445cffbbcdcaf79164d1b88775c4854e712bc1c2cc`), `status: 1`, `gasUsed: 1,750,000`, `effectiveGasPrice: 126.5625 gwei`, `fee: 0.221484375 QOR`
  - Cryptographic Verification: `4,627`B ML-DSA-87 signature verified on-chain by `0x...0a01` and independently offline via `@qorechain/qoresign` `pqVerify` (`true`); `143`B canonical V2 DA payload (`version: 2`, `feeVault: 0x7DE7d6CC...`, `depositCutoffBlockNumber: 10862718`, `postAccountCount: 1`, `marketsCount: 0`, `withdrawalsCount: 1`); `newStateRoot: 0x54cd92d56bfdcddc1d225dfbe20026368ca47d92ba91ac4a7ba49388f926e41e`, `withdrawalRoot: 0x738723376291e546fb9663f3bda6c0580ddd3ba9c4e11ff2ffb25fb25015b38d`, `dataHash: 0xf309739625c4ed881686186f25324f0ae612551676dff842a20e944e2068f117`.
- **V2 Live Merkle Withdrawal (`executeWithdrawal`, `0.01 QOR`, 7-field leaf, after `720s >= 600s` `challengeWindow`):**
  - Tx Hash: [`0x142b21df215894bbd0e6cb53fa3543e1c537407bef8e9b933b7695464b5b1bdc`](https://explore.qore.network/tx/0x142b21df215894bbd0e6cb53fa3543e1c537407bef8e9b933b7695464b5b1bdc)
  - Block: `#10863245` (`0xd616febf80751715a2d5acf819bd23e5e403f33d03ea57f459058dcddd5558c3`), `status: 1`, `gasUsed: 125,000`, `effectiveGasPrice: 126.5625 gwei`, `fee: 0.0158203125 QOR`
  - Event: `WithdrawalExecuted(1, 0, 0x7DE7d6CC73002f44A76334392555C9A4dDc0B561, 0x0, 10000000000000000)`
  - Replay Protection (`staticCall`): `executedWithdrawals(0x73872337...) === true`; duplicate submission strictly reverted with `WithdrawalAlreadyProcessed`.
  - Contract Balance Conservation: `10.0 QOR` bond + `0.02 QOR` deposit − `0.01 QOR` withdrawal = **`10.01 QOR`** exact.

### 1.3 Live Watchtower, Portable Receipt & Cosmos PQC Registry Proofs

- **Live Watchtower V2 Daemon (`deployments/watchtower-v2.db`, CometBFT `Header.Hash()` + EIP-7702 MPT + Architecture A+):**
  - Pinned two-source verified CometBFT checkpoint (`deployments/comet-checkpoint.json`) + unbroken `parentHash` chain + EVM `transactionsRoot` / `receiptsRoot` MPT proofs (including EIP-7702 Type `0x04` verification at live Diana block `#11018446`) + independent SQLite v2 custody replay:
  - Verified read-only preflight (`npm run batch2:orchestrate -- --check-only`, `2026-12-02`): `status: "VERIFIED_PROTOCOL_ACTIVITY_CATCHING_UP"`, `integrityStatus: "HEALTHY_AND_VERIFIED"`, `onchainBatchId: 1`, `wtBatchId: 1`, `latestProtocolActivity: #10862739`, `cursor: #11143535` (Diana tip `#11170653`, catching up through empty historical blocks), `0` gaps, `0` parent-hash breaks, `0` non-V2 blocks, `0` fraud alerts.
  - Verified Batch `#1` state parity: `depositsIngested: 1`, `batchesVerified: 1`, `withdrawalsExecuted: 1`, `latestVerifiedBatchId: 1`, `latestVerifiedStateRoot: 0x54cd92d56bfdcddc1d225dfbe20026368ca47d92ba91ac4a7ba49388f926e41e`.
- **Portable Settlement Receipt (`oreveil-settlement-receipt-v1`, Batch `#1`):**
  - Artifact: [`deployments/receipt-v2-batch1.json`](deployments/receipt-v2-batch1.json) built directly from live Diana V2 Batch `#1` (`0x5b691f9e...`) & Withdrawal (`0x142b21df...`).
  - Reproducible via `npm run verify:receipt:offline` (**`5/5 [PASS]`**) and `npm run verify:receipt` (**`16/16 [PASS]`** against live Diana RPC snapshot `#11170175`).
- **On-Chain ML-KEM-1024 Cosmos Registry (`#10372805`):**
  - Tx Hash: [`767C59413D80DA843CC11C2D81164267E0993625B93E70EAFF7D8BA21A4961B5`](https://explore.qore.network/tx/767C59413D80DA843CC11C2D81164267E0993625B93E70EAFF7D8BA21A4961B5)
  - Endpoint: `https://api-testnet.qore.host/qorechain/pqc/v1/kem/qor10hnadnrnqqh5ffmrxsuj24wf5nwupdtp0zw8kt` (`mlkem1024`, Algorithm ID `2`, `1,568`B public key, Keccak-256 `0x58b89cf2e09ab9defcab9a3576ad66612ebf99c3db9792073494fe3337623982`).
- **On-Chain ML-DSA-87 Identity Parity (`0x...0a02`):**
  - `pqcKeyStatus(0x7DE7d6CC73002f44A76334392555C9A4dDc0B561)`: `registered: true`, `algorithmId: 1 (ML-DSA-87)`, `possessionProven: true`, `2,592`B public key Keccak-256 `0x4be854456127617ce58f5e3e4bc532f2a8bc9aacf74942f817cec95c790e6629` matches `OreVeilSettler.sequencerPublicKey()` bit-for-bit.
- **Live Cosmos AMM Pool #2 Swap (Ship Weeks Badge #4, `#10484670`):**
  - Tx Hash: [`660C8D14A29D97358C235DBEB1BC2BE7FDCDACE25FD0E3B03A2101A585B8D415`](https://explore.qore.network/tx/660C8D14A29D97358C235DBEB1BC2BE7FDCDACE25FD0E3B03A2101A585B8D415) (`1000 uqor` -> `fUSD` via `/qorechain.amm.v1.MsgSwapExactIn`, hybrid `pqc-sign-bytes-v2`).

---

## 2. Unified Verification Suite, Local 5-Batch Proof, CBOM & Dependency Audit (`VERIFIED BY TEST`)

- **Build & Typecheck:** `npm run build` (`npx hardhat compile && npx tsc --noEmit`) — **Exit `0`** (0 warnings/errors).
- **Canonical Fresh-Clone V2 Test Suite (`npm test`):**
  - Executes all **28 fresh-clone-safe V2 unit & integration suites** with zero `.env` or private keys required:
    `LocalAcceptance`, `LocalFiveBatchValidation`, `V2EndToEnd`, `Batch2Orchestrator`, `BatchEncoding`, `BatchSequencer`, `CbomAudit`, `DeploymentGuards`, `FuzzChaosEngine`, `GasCapacityBenchmark`, `KemRegistryVerification`, `MatchingEngine`, `McpServer`, `OffchainPipeline`, `OperatorLogicUnit`, `OrderSealing`, `OreVeilSettler`, `SafetyGuards`, `ScopedEvmWindow`, `Stage6CustodyAccounting`, `Stage6CustodySafety`, `Stage6DepositIngestion`, `UiServer`, `Watchtower`, `WatchtowerAutoChallenge`, `WatchtowerBoundedSync`, `WatchtowerHardening`, `WorkshopExtensions`.
  - **Verified Result:** **`527 passing, 0 pending, 0 failing`** (exit code `0`).
- **Sequential Local Five-Batch Validation (`npm run local:batches1to5`, `test/integration/LocalFiveBatchValidation.test.ts`):**
  - Exercises real sequential `Batches 1–5` through `OreVeilSettler.sol`, real ML-DSA-87 signing (`@qorechain/qoresign`), canonical V2 DA payloads, state-root chaining, multi-asset custody conservation (`totalUserLiabilitiesNative/Token`, `sequencerBond`, `feeVault` inside ledger without double-counting, pending vs executed withdrawals, and Watchtower SQLite parity), challenge-window enforcement, duplicate-submission protection, and persisted-batch `--resume` recovery on Hardhat EVM (`chainId: 31337`).
- **Operator & Live-RPC Dry-Run Suite (`npm run test:operator`):**
  - Executes the **4** read-only operator suites (`PreflightCheck.test.ts`, `WithdrawalTreePipeline.test.ts`, `DryRunSimulation.test.ts` [20/20 against live Diana V2 `0x20451C81...`], and `Batch2Simulation.test.ts` [6/6], guarded by `readOnlyOperatorGuard` blocking tx signing/broadcasts) cleanly with **`58 passing, 0 pending, 0 failing`** (exit code `0`). *(Note: `Batch2Orchestrator.test.ts` [16/16] now uses ephemeral keys and runs inside clean-clone `npm test`.)*
  - *(Live broadcast suites remain isolated under `npm run test:live`; `LiveBroadcast.test.ts` fails closed on `EXPIRED` scoped EVM windows as designed.)*
- **Path B Workshop Extensions (`test/unit/WorkshopExtensions.test.ts`):**
  - Self-authenticating **ML-DSA-44** (`qledger-v1`, `1,312`B pk / `2,420`B sig, `deriveL2AddressFromMLDSA44` pubkey-to-trader spoof defense, `requirePqOrderAuth=true` strict rejection of classical ECDSA), **Canonical Pre-Batch L2 Order Inbox** (`sequencer/orderInbox.ts` SQLite persistence across restarts), and **Portable Settlement Receipts** (`scripts/lib/settlementReceipt.ts` with decoded DA-to-withdrawal-proof cross-check).
- **CycloneDX 1.6 CBOM Audit (`npm run audit:cbom`, `cbom.json`):**
  - Generated via `@qorechain/qorescan`, cataloging all **7** protocol cryptographic assets: NIST FIPS 204 (`ML-DSA-87`, `ML-DSA-44`), NIST FIPS 203 (`ML-KEM-1024`), NIST FIPS 202 (`SHAKE-256`), NIST SP 800-38D (`AES-256-GCM`: 256-bit key, 96-bit IV, 128-bit tag), `Keccak-256`, and classical `ECDSA-secp256k1` (`quantumSafe: false`, explicitly scoped to L1 EVM tx envelopes and opt-out EIP-712 trader auth). Verified by `test/unit/CbomAudit.test.ts` (**`13/13 passing`**).
- **Dependency Security Audit (`npm audit --json` & `npm audit --omit=dev --json`):**
  - Applied targeted conservative `overrides` in `package.json` (`cross-spawn@^7.1.2`, `ws@^8.0.0: ^8.23.1`, `lodash@^4.18.1`, `serialize-javascript@^7.1.5`, `tmp@^0.2.7`) and removed unused `node-fetch`, validated across `npm ci`, `npm run build`, `npm test`, `local:batches1to5`, `verify:diana:readonly`, and `mcp:server`.
  - **Production runtime (`npm audit --omit=dev --json`) & Frontend (`ui/web npm audit --json`):** **`0` vulnerabilities** (`0 critical, 0 high, 0 moderate, 0 low`).
  - **Full workspace (`npm audit --json`):** **`44` advisories** (`0 critical, 0 high, 17 moderate, 27 low`), **100% isolated in `devDependencies`** (`hardhat`, `mocha`, `solidity-coverage`, `eth-gas-reporter`, `@nomicfoundation/*` legacy transitive chains that would require breaking `hardhat@3.x` / `ethers@5.x` downgrades rejected intentionally). `@qorechain/rdk` remains unused (`0` imports).

---

## 3. Deterministic FBA Engine & Fraud Protection Verification (`VERIFIED BY TEST`)

- **FBA Uniform-Price Clearing (`sequencer/matchingEngine.ts` + `test/helpers/referenceMatcher.ts`):**
  - BCS decoupled marginal rationing ($P_M^B, P_M^S$ strictly decoupled from midpoint clearing price $P^* = \lfloor (P_{\min} + P_{\max})/2 \rfloor$), discrete quantum dust trimming ($\Delta q_{\min}$), Hamilton-Hare largest-remainder quote apportionment across 6–18 decimal pairs, seller-deducted fee conservation, 64-bit `BigInt` Model A fill-based nonces, 20-permutation shuffle invariance, and 50-book randomized cross-check against a cleanroom reference matcher (`0` imports from production code).
- **On-Chain Optimistic Fraud Protection (`contracts/OreVeilSettler.sol`):**
  - `challengeBatch(...)` (Reasons `1`–`5`: prev root, data hash, deposit root, withdrawal overflow, withdrawal root) and `challengeStateTransition(...)` (Reasons `6`–`7`: account-state transition recomputation against on-chain `depositLog` and skipped deposit detection), bounded to `MAX_CHALLENGEABLE_ACCOUNTS = 256`.
  - Valid fraud challenge rolls back the fraudulent batch, permanently halts the sequencer (`HALTED`), awards 50% (`5.0 QOR`) of the `10.0 QOR` bond to the challenger, and burns 50% (`5.0 QOR`) to `0x...dEaD`.

---

## 4. V2 Gas Capacity & Scalability Benchmark (`VERIFIED BY TEST`)

Measured in `test/unit/GasCapacityBenchmark.test.ts` (local Hardhat EVM, 9800 config — not live Diana receipts):

| Account Scale ($N$) | Calldata Payload | Execution Gas | Headroom vs. SDK Tx Cap (30M) | Headroom vs. Diana Block Limit (500M) |
|---|---:|---:|---:|---:|
| $N = 10$ | `1,540` B | `232,374` | `99.2%` | `99.95%` |
| $N = 50$ | `5,380` B | `484,511` | `98.4%` | `99.90%` |
| $N = 100$ | `10,180` B | `804,217` | `97.3%` | `99.84%` |
| $N = 200$ | `19,780` B | `1,460,347` | `95.1%` | `99.71%` |
| $N = 256$ (Baseline) | `25,156` B | `1,836,556` | `93.9%` | `99.63%` |
| **$N = 256$ (Worst-Case: 40 fills + 10 withdrawals)** | **`29,188` B** | **`4,272,561`** | **`85.8%`** | **`99.15%`** |

*(Live Diana EVM block gas limit verified via `eth_getBlockByNumber("latest")` = `500,000,000`; `@qorechain/sdk` `EVM_TX_MAX_GAS_DEFAULT` = `30,000,000`.)*

---

## 5. Explicit Architectural Boundaries & Post-Hackathon Scope

- **Path B Custom EVM vs. Native Cosmos `x/rdk`:** OreVeil anchors full DA (`daPayload`) via EVM calldata in `OreVeilSettler.sol` (`10.0 QOR` bond, `600s` challenge window, `3,600s` liveness timeout). Although `@qorechain/rdk` is listed in `package.json`, it is not imported or used; OreVeil does not claim Cosmos `x/rdk` native blob DA.
- **Live V2 Multi-Batch & FBA Trade Fill Scope:** Only **Batch `#1`** has been settled live on Diana Testnet (`marketsCount = 0`: L1 deposit custody + ML-DSA-87 settlement + 7-field Merkle withdrawal). Sequential `Batches 1–5` and multi-asset ML-KEM-1024 + FBA trade matching are verified locally in Hardhat (`LocalFiveBatchValidation.test.ts`, `V2EndToEnd.test.ts`, `LocalAcceptance.test.ts`, `MatchingEngine.test.ts`) and via read-only live Diana `staticCall` dry-runs (`DryRunSimulation.test.ts`, `batch2:orchestrate -- --check-only`). Live Diana execution of `Batches 2–6` remains **Planned** pending explicit human authorization to open a fresh scoped EVM window.
- **Live Fraud Slashing, Independent Audit & Multisig Governance:** On-chain fraud challenges (`challengeBatch` / `challengeStateTransition`) are verified locally in Hardhat (not broadcast on live Diana so as not to permanently halt the active V2 sequencer). `OREVEIL_AUTO_CHALLENGE` defaults to `false` (monitoring-only). No independent third-party security audit or formal verification has been completed to date; independent security reviews, protocol standardisation, PQC multisig governance, and mainnet readiness are tracked under the **Long-Term Protocol Roadmap** in [`README.md`](README.md).
- **Cryptographic & Trust Boundaries:** L1 batch settlement strictly requires **ML-DSA-87**; trader orders support **ML-DSA-44** (`qledger-v1`, enforceable via `requirePqOrderAuth: true`), **ML-DSA-87**, and backward-compatible EIP-712 **ECDSA** (classical). The off-chain sequencer is trusted for pre-batch confidentiality and clearing-price global optimality over encrypted orders; on-chain fraud proofs verify DA conservation, nonces, deposits, fees, quote arithmetic, state transitions (`<= 256` accounts), and withdrawal backing.

---

## 6. Appendix: Archived V1 Historical Evidence Ledger (`0xc6dCB457...`)

Preserved from initial V1 testnet execution (`deployments/diana.json`, tagged at `v1-diana-archive`):

| V1 Operation | Block | Transaction Hash |
|---|---:|---|
| V1 Batch `#1` Settlement | `#10438858` | [`0x9cc8a59ad33de51cf9d502954e7279d54628ba12609de190e684b6ff64636695`](https://explore.qore.network/tx/0x9cc8a59ad33de51cf9d502954e7279d54628ba12609de190e684b6ff64636695) |
| V1 Deposit `#1` (`1.0 QOR`) | `#10494578` | [`0x78082f34688d43bab5edfb6e92f246d44ae5bf76dee36908e6668cd65eebfbaf`](https://explore.qore.network/tx/0x78082f34688d43bab5edfb6e92f246d44ae5bf76dee36908e6668cd65eebfbaf) |
| V1 Batch `#2` Settlement | `#10494583` | [`0x1c2f661c67a2bd1cc46e7ba7ffb68bf8086a5ac527e6fecc135c9f38d9150539`](https://explore.qore.network/tx/0x1c2f661c67a2bd1cc46e7ba7ffb68bf8086a5ac527e6fecc135c9f38d9150539) |
| V1 Merkle Withdrawal (`1.0 QOR`) | `#10494588` | [`0xad360100c3257eeba220a18528f33cee7f604d1e14f3acd8f7d172acbdffb15f`](https://explore.qore.network/tx/0xad360100c3257eeba220a18528f33cee7f604d1e14f3acd8f7d172acbdffb15f) |
