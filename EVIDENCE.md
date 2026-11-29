# OreVeil Protocol: Diana Testnet Cryptographic Evidence Ledger (`EVIDENCE.md`)

This document records cryptographically verifiable transaction receipts, block numbers, and
precompile execution proofs executed against QoreChain Diana Testnet (`chainId: 9800`).

> [!IMPORTANT]
> **V1 Historical vs. V2 Live Diana Deployment Ledger:**
> - **Legacy V1 (`0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44`)**: Historical V1 batches (`Batch #1`, `Deposit #1`, `Batch #2`, `Withdrawal #0`) below were executed on the historical **V1** contract (`deployments/diana.json`).
> - **OreVeil V2 (`0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0`) — Deployed, Configured & Sequencer-Registered on Diana Testnet (Stages 1–5 Complete):**
>   - **Stage 2 (Deploy):** `0x0aaccde6140f23f4004b518cd5a78df087859b96d84af3886dd9027ff7d3e45f` (Block `#10845301`, `deployments/diana-v2.json`).
>   - **Stage 3 (Scoped Window):** `790583A8FC691F450295D21DCE27A6965A87CF5DB5539556A602C6635106AA17` (Block `#10848748`, `allowedTargets: ["0x20451c81515e35ab3389d9344c06b2b9f36e8ee0"]`).
>   - **Stage 4 (Configuration):** `setTimingParameters(600, 3600)` `0x96cd75500fb0b0c7d56b606f7f8f91e19b42977ce4a8b42524578c2849c4c094` (`#10849471`); `setTrustedFeeVault` `0xc152b5d21d57b1e03751e3eb2c18006b9694efabaa267eab479b4e779fa0a68a` (`#10849473`).
>   - **Stage 5 (Sequencer Registration + `10.0 QOR` Bond):** `0xd8f6822619f528c2de0d7b721f94b1c7f343dde3d311c4cf272422eea7c9dc92` (`#10849785`, `verify-settler-v2.ts`: `9/9 [PASSED]`).

---

## Live Batch Settlement Proof: Batch #1
- **Status**: `MINED_AND_VERIFIED`
- **Timestamp**: `2026-11-20T14:52:58.314Z`
- **Network**: QoreChain Diana Testnet (`chainId: 9800`, Cosmos `qorechain-diana`)
- **Settler Contract**: [`0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44`](https://explore.qore.network/address/0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44)
- **Transaction Hash**: [`0x9cc8a59ad33de51cf9d502954e7279d54628ba12609de190e684b6ff64636695`](https://explore.qore.network/tx/0x9cc8a59ad33de51cf9d502954e7279d54628ba12609de190e684b6ff64636695)
- **Mined Block**: [`#10438858`](https://explore.qore.network/block/10438858)
- **Block Hash**: `0x727e34881833fb45c60c267156dcb8506b2aade76366e2c67eb6e86cd22ed15a`
- **Gas Consumed**: `1,750,000` gas units
- **Effective Gas Price**: `126.56 gwei` (Consensus floor: `>= 100.0 gwei`)
- **Total Fee Burned**: `0.221484375 QOR`
- **Deployer Account**: `0x7DE7d6CC73002f44A76334392555C9A4dDc0B561`
- **Deployer Balance Delta**: `228.79979088 QOR` ➔ `228.578306505 QOR` (`-0.221484375 QOR`)
- **Anchored State Root**: `0xee7f44e0fcdcf09951ea456e0d9f8b5276aec06384a82e2497675f3c40381e24`
- **On-Chain Sequence Advancement**: `latestBatchId` advanced from `0` ➔ `1`
- **Cryptographic Invariants**:
  - NIST FIPS 203 (ML-KEM-1024): 1,568-byte client ciphertexts and authenticated AES-256-GCM payloads
  - NIST FIPS 204 (ML-DSA-87): 4,627-byte digital signature verified via precompile `0x...0a01`
  - Zero-Wei Conservation: Strict mathematical balance conservation across all matched accounts

---

## Live AMM Pool Swap Proof: Ship Weeks Badge ("First swap in a pool")
- **Status**: `MINED_AND_VERIFIED`
- **Timestamp**: `2026-11-21T09:04:56.000Z`
- **Network**: QoreChain Diana Testnet (Cosmos `qorechain-diana`)
- **Transaction Hash**: [`660C8D14A29D97358C235DBEB1BC2BE7FDCDACE25FD0E3B03A2101A585B8D415`](https://explore.qore.network/tx/660C8D14A29D97358C235DBEB1BC2BE7FDCDACE25FD0E3B03A2101A585B8D415)
- **Mined Block**: [`#10484670`](https://explore.qore.network/block/10484670)
- **Sender Address**: `qor10hnadnrnqqh5ffmrxsuj24wf5nwupdtp0zw8kt`
- **AMM Pool ID**: `Pool #2` (Constant Product)
- **Token In**: `1000 uqor` ($0.001\text{ QOR}$)
- **Token Out**: `erc20:0x97143B771D34ddb9130b807b135Ae675A5a963CA` (`fUSD`)
- **Gas Consumed**: `266,151` / `1,000,000` gas units
- **Fee Paid**: `200000 uqor` (`0.2 QOR`)
- **Message Type**: `/qorechain.amm.v1.MsgSwapExactIn`
- **Signer Mode**: Hybrid `pqc-sign-bytes-v2` (`EthNativeSigner` + ML-DSA-87 account key)
- **Portal Verification**: Enables 4th Ship Weeks Badge on `https://build.qorechain.io/me` and proves `AMM pools` network feature.

---

## Formal Post-Quantum CBOM Audit Proof (CycloneDX 1.6 & QoreScan)
- **Status**: `VERIFIED_AND_CERTIFIED`
- **Specification**: CycloneDX 1.6 (`cbom.json`)
- **Generator**: `scripts/generate-cbom.ts` (`npm run audit:cbom`)
- **Audit Toolchain**: `@qorechain/qorescan` (`^0.1.0`)
- **Test Suite**: `test/unit/CbomAudit.test.ts` (12/12 passing; 251/251 repository-wide)
- **Catalogued Cryptographic Primitives**:
  - **NIST FIPS 204 (ML-DSA-87 / Dilithium-5)**: NIST Security Level 5, 2,592-byte public key, 4,627-byte digital signature, verified on Diana Testnet via precompile `0x0000000000000000000000000000000000000a01`.
  - **NIST FIPS 203 (ML-KEM-1024 / Kyber-1024)**: NIST Security Level 5, 1,568-byte public key, 1,568-byte ciphertext, 32-byte shared secret for client order sealing.
  - **NIST FIPS 202 (SHAKE-256)**: XOF digest for `pqc-sign-bytes-v2` domain separation.
  - **NIST SP 800-38D (AES-256-GCM)**: Authenticated symmetric payload encryption (256-bit key, 96-bit IV, 128-bit auth tag).
  - **Keccak-256**: EVM state root and withdrawal Merkle leaf hashing.
- **Quantum-Safe Certification**: Certified `quantumSafe: true` for all state commitment paths. Zero classical signature schemes (ECDSA/Ed25519) permitted for batch anchoring.
- **Portal Verification**: Enables `QoreScan` verification under Kits and SDKs used and `Security auditing / CBOM` under Network features on `build.qorechain.io`.

---

## Live Multi-Asset Vault Ingress Proof: Deposit #1
- **Status**: `MINED_AND_VERIFIED`
- **Timestamp**: `2026-11-21T13:01:05.000Z`
- **Network**: QoreChain Diana Testnet (`chainId: 9800`, Cosmos `qorechain-diana`)
- **Settler Contract**: [`0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44`](https://explore.qore.network/address/0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44)
- **Transaction Hash**: [`0x78082f34688d43bab5edfb6e92f246d44ae5bf76dee36908e6668cd65eebfbaf`](https://explore.qore.network/tx/0x78082f34688d43bab5edfb6e92f246d44ae5bf76dee36908e6668cd65eebfbaf)
- **Mined Block**: [`#10494578`](https://explore.qore.network/block/10494578)
- **Depositor**: `0x7DE7d6CC73002f44A76334392555C9A4dDc0B561`
- **Asset Deposited**: `0x0000000000000000000000000000000000000000` (Native QOR)
- **Amount Deposited**: `1.0 QOR` ($10^{18}\text{ wei}$)
- **Gas Consumed**: `175,000` units
- **Fee Burned**: `0.0221484375 QOR`
- **Event Emitted**: `Deposited(0x7DE7d6CC..., address(0), 1.0 QOR)`

---

## Live Batch Settlement Proof: Batch #2 (Quantum Settlement Anchor)
- **Status**: `MINED_AND_VERIFIED`
- **Timestamp**: `2026-11-21T13:01:14.000Z`
- **Network**: QoreChain Diana Testnet (`chainId: 9800`, Cosmos `qorechain-diana`)
- **Settler Contract**: [`0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44`](https://explore.qore.network/address/0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44)
- **Transaction Hash**: [`0x1c2f661c67a2bd1cc46e7ba7ffb68bf8086a5ac527e6fecc135c9f38d9150539`](https://explore.qore.network/tx/0x1c2f661c67a2bd1cc46e7ba7ffb68bf8086a5ac527e6fecc135c9f38d9150539)
- **Mined Block**: [`#10494583`](https://explore.qore.network/block/10494583)
- **Target Batch ID**: `#2`
- **Previous State Root**: `0xee7f44e0fcdcf09951ea456e0d9f8b5276aec06384a82e2497675f3c40381e24` (Matches Batch #1)
- **New State Root**: `0xf376c36c3aa86fd06147ad291868cd35b28c338937f70fabc994aa0745c8608b`
- **Anchored Withdrawal Root**: `0xfd5acf917be2d0c2cb4cfecbb86fc9a630182549e25d4fd05590dfac074359d9`
- **Cryptographic Signature**: NIST FIPS 204 (ML-DSA-87 / Dilithium-5) 4,627 bytes verified on-chain via precompile `0x0000000000000000000000000000000000000a01`.
- **On-Chain Sequence Advancement**: `latestBatchId` advanced from `1` ➔ `2`

---

## Live Trustless Merkle Withdrawal Proof: Batch #2 (Index #0)
- **Status**: `MINED_AND_VERIFIED`
- **Timestamp**: `2026-11-21T13:01:23.225Z`
- **Network**: QoreChain Diana Testnet (`chainId: 9800`, Cosmos `qorechain-diana`)
- **Settler Contract**: [`0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44`](https://explore.qore.network/address/0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44)
- **Transaction Hash**: [`0xad360100c3257eeba220a18528f33cee7f604d1e14f3acd8f7d172acbdffb15f`](https://explore.qore.network/tx/0xad360100c3257eeba220a18528f33cee7f604d1e14f3acd8f7d172acbdffb15f)
- **Mined Block**: [`#10494588`](https://explore.qore.network/block/10494588)
- **Block Hash**: `0xf1a2e3ad117d2d46253b4b06ca49a35d174b1d0c2bd30586dd736e5fa1139979`
- **Recipient Address**: `0x7DE7d6CC73002f44A76334392555C9A4dDc0B561`
- **Asset Disbursed**: `0x0000000000000000000000000000000000000000` (Native QOR)
- **Disbursed Amount**: `1.0 QOR`
- **Merkle Domain Leaf**: `0xfd5acf917be2d0c2cb4cfecbb86fc9a630182549e25d4fd05590dfac074359d9`
- **Checks-Effects-Interactions**: `executedWithdrawals[leaf] = true` verified
- **Gas Consumed**: `125,000` gas units
- **Effective Gas Price**: `126.56 gwei` (Consensus floor: `>= 100.0 gwei`)
- **Total Fee Burned**: `0.0158203125 QOR`
- **Replay Protection**: Second submission strictly reverted on-chain with `WithdrawalAlreadyProcessed()`.

---

## Stage 5: Deterministic Frequent Batch Auction Engine & Gate Closure Evidence
- **Status**: `VERIFIED_LOCAL_HARNESS`
- **Timestamp**: `2026-11-24T16:50:00.000Z`
- **Network**: QoreChain Diana Testnet (`chainId: 9800`, Cosmos `qorechain-diana`)
- **Objectives Implemented & Verified**:
  - `sequencer/matchingEngine.ts`:
    - **BCS Decoupled Marginal Rationing ($P_M^B, P_M^S$ strictly decoupled from $P^*$)**:
      - Resolves the inframarginal allocation contradiction where asymmetric orderbooks (e.g. BUY 10@100, BUY 10@95, SELL 5@90, SELL 20@110) cleared at a lower midpoint plateau ($P^* = 95$) but eligible sell liquidity was insufficient for all $p \ge P^*$ bids.
      - Decoupled marginal allocation identifies marginal price level $P_M^B = 100$, fills inframarginal bids ($p > P_M^B$) 100%, fills marginal bids ($p = P_M^B$) pro-rata (BUY A gets 5 units / 50%), and excludes lower bids ($p < P_M^B$, BUY B gets 0 units). Dual logic applied symmetrically to sellers ($P_M^S = 90$, SELL A gets 5 units / 100%, SELL B gets 0 units).
      - Executed volume $Q_{\text{final}} = 5$ at uniform price $P^* = 95$, ensuring perfect conservation and zero negative trader surplus.
    - **Deterministic Midpoint Plateau & Zero-Total-Quote Rejection**:
      - Resolves multi-price maximum volume plateaus via deterministic midpoint $P^* = \lfloor (P_{\min} + P_{\max}) / 2 \rfloor$.
      - If integer quote volume evaluates to zero quote units ($\text{TotalQuote} == 0$), engine rejects the match and safely clears zero volume.
    - **Discrete Quantum Dust Trimming Post-Validation**:
      - Enforces that every retained fill in the auction book must strictly satisfy $\text{baseAmountFilled} \ge \Delta q_{\min} = \lceil \frac{10^{\text{baseDec}} \cdot 10^{18}}{P^* \cdot 10^{\text{quoteDec}}} \rceil$.
      - If mutual volume trimming reduces an order below $\Delta q_{\min}$, the fill is completely deleted, $Q_{\text{final}} = \min(V_{\text{buy}}, V_{\text{sell}})$ is recalculated, and trimming repeats until all fills satisfy $\Delta q_{\min}$ and $\sum q_{\text{buy}} \equiv \sum q_{\text{sell}}$, or safely resolves to zero fills.
    - **Hamilton-Hare (Largest Remainder Method) Quote Apportionment**:
      - Computes canonical market $\text{TotalQuote} = \lfloor \frac{Q_{\text{final}} \cdot P^* \cdot 10^{\text{quoteDec}}}{10^{\text{baseDec}} \cdot 10^{18}} \rfloor$ once.
      - Apportions floor quote units to buyers and sellers, allocating fractional remainders $+1n$ to orders with largest remainders.
      - Deterministic tie-breaking: `orderNonce` ascending, then `trader.toLowerCase()` ascending.
      - Completely eliminates the arbitrary single-record quote adjustment (`sellFillRecords[0] += quoteDiff`).
    - **Seller-Deducted Protocol Fee Accounting & uint64 Boundary Guard**:
      - Buyers pay gross quote; sellers receive net quote ($\text{net} = \text{gross} - \text{fee}$); fee vault receives total fees.
      - Strict conservation invariant verified: $\sum \text{buyerQuote} \equiv \sum \text{sellerNetQuote} + \sum \text{sellerFee} \equiv \text{TotalQuote}$.
      - Enforces `fee <= MAX_ENCODABLE_FEE` ($2^{64}-1$) boundary checks in matching engine and DA serialization.
    - **Model A Fill-Based Nonce Policy**:
      - `AccountLedger` maintains persistent `consumedFillNonces: Map<string, Set<bigint>>`.
      - Only executed orders consume persistent nonces upon fill generation. Unfilled and zero-fill orders expire cryptographically with their signed `epochId` and do not consume nonces.
      - Intra-epoch deduplication: drops all conflicting/equivocating orders sharing `(trader, nonce)` within a batch.
      - Inter-batch replay rejection: drops any order attempting to reuse a previously consumed fill nonce.
    - **Full 64-Bit Nonce Precision via BigInt**:
      - Enforces `bigint` precision throughout `OrderParams`, `AccountLedger`, `TradeFill`, `decodeOrderBinary`, `sealOrder`, `unsealOrder`, `watcher.ts`, and `batchEncoding.ts`. Nonces strictly bounded in $[0, 2^{64}-1]$.
  - `test/helpers/referenceMatcher.ts`:
    - **Cleanroom Independent Reference Verifier**:
      - Zero imports from `sequencer/matchingEngine.ts`.
      - Implements 32-bit Knuth LCG `SeededPRNG` (seed: `0x05765001`).
      - Independent reference implementation of BCS price discovery, decoupled marginal allocation, discrete quantum dust trimming, and Hamilton-Hare quote apportionment.
  - `watchtower/watcher.ts`:
    - Maintains `consumedFillNonces` mapping.
    - In `replayBatchFromDA()`, indexes `(fill.trader, fill.orderNonce)` from Layer 1 `daPayload` fill records into `consumedFillNonces`.
    - If a fill record reuses a previously executed nonce, immediately aborts replay and flags `FraudAlert` with `REPLAYED_FILL_NONCE`.
    - Automated Chain Reorganization Recovery: `rollbackToBatch(targetBatchId)` rolls back state and un-consumes nonces from orphaned batches; `handleReorg(canonicalEvents, daPayloads)` re-synchronizes canonical history and halts with structured alert upon missing DA calldata.
- **Evidence Classification Ledger**:
  - **Unit & Mathematical Invariant Tests (`VERIFIED BY TEST`)**:
    - 39/39 tests in `test/unit/MatchingEngine.test.ts` pass covering:
      - Mandatory asymmetric test case (5 units @ P*=95).
      - Plateau midpoint resolution and limit price boundary enforcement.
      - Pro-rata marginal fairness and base remainder tie-breaking.
      - Pre-allocation quantum dust filtering, zero-quote rejection, and discrete quantum dust trimming loop.
      - Hamilton-Hare dual quote apportionment with odd remainders.
      - Seller-deducted fee accounting, fee vault crediting, and uint64 max fee capacity boundary.
      - Full 64-bit nonce precision ($> \text{Number.MAX\_SAFE\_INTEGER}$) and anti-replay protection.
      - Model A fill-based nonce consumption, intra-epoch duplicate dropping, and replay rejection.
      - 20-permutation shuffle invariance using seed `0x05765001` (100% identical outputs).
      - 50-book randomized cross-check against cleanroom `referenceMatcher.ts` (100% equivalence).
      - Watchtower automated chain reorganization rollback, nonce restoration, and missing DA failure handling.
  - **Unified Repository Test Suite (`VERIFIED BY TEST`)**:
    - **Single Unified Test Run across all 25 unit test suites**:
      - Command: `npx hardhat test test/unit/BatchEncoding.test.ts test/unit/BatchSequencer.test.ts test/unit/OrderSealing.test.ts test/unit/MatchingEngine.test.ts test/unit/OreVeilSettler.test.ts test/unit/Stage6CustodyAccounting.test.ts test/unit/Stage6CustodySafety.test.ts test/unit/Stage6DepositIngestion.test.ts test/unit/Watchtower.test.ts test/unit/GasCapacityBenchmark.test.ts test/unit/McpServer.test.ts test/unit/PreflightCheck.test.ts test/unit/OffchainPipeline.test.ts test/unit/WithdrawalTreePipeline.test.ts test/unit/MerkleWithdrawalEgress.test.ts test/unit/MultiDepositStress.test.ts test/unit/MultiWithdrawalStress.test.ts test/unit/Batch3StressPipeline.test.ts test/unit/FuzzChaosEngine.test.ts test/unit/SafetyGuards.test.ts test/unit/VaultIngress.test.ts test/unit/CbomAudit.test.ts test/unit/DryRunSimulation.test.ts test/unit/AmmSwapBadge.test.ts test/unit/KemRegistryVerification.test.ts`
      - **Result**: **419 passing**, **53 pending**, **0 failing**.
      - **Process Exit Code**: `0`.
      - **25 Included Test Suites**:
        1. `test/unit/BatchEncoding.test.ts`
        2. `test/unit/BatchSequencer.test.ts`
        3. `test/unit/OrderSealing.test.ts`
        4. `test/unit/MatchingEngine.test.ts`
        5. `test/unit/OreVeilSettler.test.ts`
        6. `test/unit/Stage6CustodyAccounting.test.ts`
        7. `test/unit/Stage6CustodySafety.test.ts`
        8. `test/unit/Stage6DepositIngestion.test.ts`
        9. `test/unit/Watchtower.test.ts` (Includes Dimension 6: 7 authenticated finalized height & CometBFT validator-set tests)
        10. `test/unit/GasCapacityBenchmark.test.ts`
        11. `test/unit/McpServer.test.ts`
        12. `test/unit/PreflightCheck.test.ts`
        13. `test/unit/OffchainPipeline.test.ts`
        14. `test/unit/WithdrawalTreePipeline.test.ts`
        15. `test/unit/MerkleWithdrawalEgress.test.ts`
        16. `test/unit/MultiDepositStress.test.ts`
        17. `test/unit/MultiWithdrawalStress.test.ts`
        18. `test/unit/Batch3StressPipeline.test.ts`
        19. `test/unit/FuzzChaosEngine.test.ts`
        20. `test/unit/SafetyGuards.test.ts`
        21. `test/unit/VaultIngress.test.ts`
        22. `test/unit/CbomAudit.test.ts`
        23. `test/unit/DryRunSimulation.test.ts`
        24. `test/unit/AmmSwapBadge.test.ts`
        25. `test/unit/KemRegistryVerification.test.ts`
      - **4 Excluded Test Suites & Rationales**:
        1. `test/unit/LiveBroadcast.test.ts`: Requires `DEPLOYER_PRIVATE_KEY` for live broadcasting pipeline rehearsal; excluded from offline safe local suite (categorized under `npm run test:live`).
        2. `test/integration/LiveDemoRun.test.ts`: Live end-to-end CLI integration test executing `scripts/live-demo-run.ts`; categorized under `npm run test:live`.
        3. `test/integration/LiveWithdrawalRun.test.ts`: Live end-to-end CLI integration test executing `scripts/live-withdrawal-run.ts`; categorized under `npm run test:live`.
        4. `test/sdk-connection.test.ts`: Phase 0 live RPC network sanity check at root of `test/` (passes 10/10 independently).
      - **Precise Attribution of 53 Pending Tests Inside the Included 25 Files**:
        - `DryRunSimulation.test.ts` (17 tests skipped): Live Diana Settler at `0xc6dCB...` runs historical V1 pre-Stage 4 bytecode and cannot simulate V2 calldata prior to V2 deployment. (D2-1..D2-4 [4] + D3-1..D3-5 [5] + D4-1..D4-4 [4] + D5-1..D5-4 [4] = 17).
        - `MerkleWithdrawalEgress.test.ts` (19 tests skipped): `DEPLOYER_PRIVATE_KEY` not injected in read-only local test mode. (D1-1..D1-4 [4] + D2-1..D2-3 [3] + D3-1..D3-5 [5] + D4-1..D4-3 [3] + D5-1..D5-4 [4] = 19).
        - `VaultIngress.test.ts` (13 tests skipped): `DEPLOYER_PRIVATE_KEY` not injected in read-only local test mode.
        - `WithdrawalTreePipeline.test.ts` (2 tests skipped): Live Diana Settler at `0xc6dCB...` runs historical V1 bytecode.
        - `Batch3StressPipeline.test.ts` (1 test skipped): Live Diana Settler at `0xc6dCB...` runs historical V1 bytecode.
        - `AmmSwapBadge.test.ts` (1 test skipped): `DEPLOYER_PRIVATE_KEY` not injected in read-only local test mode.
        - *Verification: 17 + 19 + 13 + 2 + 1 + 1 = exactly 53 pending tests. In canonical `npm run test:unit` (which runs 10 test suites), only `DryRunSimulation.test.ts` is present among these, yielding exactly 17 pending tests.*
  - **TypeScript Compilation (`VERIFIED FROM SOURCE`)**:
    - `npx tsc --noEmit`: Clean compilation with 0 errors.
  - **Solidity Smart Contract Compilation (`VERIFIED FROM SOURCE`)**:
    - `npx hardhat compile`: Clean compilation with 0 errors.

---

## OreVeil V2: Account-State Transition Fraud Protection & Optimistic Settlement Evidence
- **Status**: `VERIFIED_BY_TEST (LOCAL_SUITE)`
- **Target Contract**: `contracts/OreVeilSettler.sol` (V2 protocol implementation)
- **Objectives Implemented & Verified**:
  - **On-Chain Fraud Challenge Matrix**:
    - Implemented `challengeBatch(...)` for Reasons `1`–`5`:
      - Reason `1` (`PREV_STATE_ROOT_MISMATCH`): Previous state root divergence.
      - Reason `2` (`DATA_HASH_MISMATCH`): Calldata payload hash divergence (`dataHash != keccak256(daPayload)`).
      - Reason `3` (`INVALID_DEPOSIT_ROOT`): Inconsistent deposit state commitment.
      - Reason `4` (`WITHDRAWAL_OVERFLOW`): Exceeds available vault liquidity.
      - Reason `5` (`INVALID_WITHDRAWAL_ROOT`): Committed withdrawal root does not match Merkle construction.
    - Implemented `challengeStateTransition(...)` for Reasons `6`–`7`:
      - Reason `6` (`INVALID_TRANSITION`): Recomputed account-state root mismatch against sequential transitions.
      - Reason `7` (`DEPOSIT_SKIPPED`): Sequencer skipped eligible deposits logged on-chain prior to `depositCutoffBlockNumber`.
  - **Account Capacity Bound**:
    - Enforces `postAccountCount <= MAX_CHALLENGEABLE_ACCOUNTS (256)` on settlement and fraud challenges.
    - Rejects N > 256 with `AccountCapacityExceeded()`.
  - **Permanent Halting & Economic Slashing**:
    - Valid fraud challenge slashes sequencer's 10 QOR bond: 50% (5 QOR) awarded to challenger, 50% (5 QOR) permanently burned (`address(0)`).
    - Transitions contract to `SettlerStatus.HALTED` permanently, protecting user funds against fraudulent state progression.
  - **Sequential Challenge-Window Finalization & Permissionless Withdrawals**:
    - Enforces `block.timestamp >= batch.timestamp + CHALLENGE_WINDOW` before batch finalization.
    - Permissionless `executeWithdrawal(...)` callable by any trader after challenge window expiry without requiring sequencer cooperation.

---

## OreVeil V2: Gas Capacity & Scalability Benchmark Evidence
- **Status**: `VERIFIED_BY_TEST (LOCAL_SUITE)`
- **Test File**: `test/unit/GasCapacityBenchmark.test.ts`
- **Benchmark Measurements Across Account Scale**:
  | Account Scale ($N$) | Calldata Payload (Bytes) | Execution Gas Consumed | Headroom vs SDK Tx Limit (30M) | Headroom vs Diana Block Limit (500M) |
  | :--- | :--- | :--- | :--- | :--- |
  | $N = 10$ | 1,540 bytes | 232,374 gas | 99.2% | 99.95% |
  | $N = 25$ | 2,980 bytes | 326,684 gas | 98.9% | 99.93% |
  | $N = 50$ | 5,380 bytes | 484,511 gas | 98.4% | 99.90% |
  | $N = 100$ | 10,180 bytes | 804,217 gas | 97.3% | 99.84% |
  | $N = 150$ | 14,980 bytes | 1,129,896 gas | 96.2% | 99.77% |
  | $N = 200$ | 19,780 bytes | 1,460,347 gas | 95.1% | 99.71% |
  | $N = 256$ (Baseline) | 25,156 bytes | 1,836,556 gas | 93.9% | 99.63% |
  | **$N = 256$ (Worst-Case)** | **29,188 bytes** | **4,272,561 gas** | **85.8%** | **99.15%** |
- **Worst-Case Benchmark Composition ($N = 256$)**:
  - 256 total accounts.
  - 40 fill records.
  - 10 withdrawal records.
  - Post-batch account insertions and zero-account compression.
- **Assertion Bound**: `assert.isBelow(gasUsed, 5_000_000n)` — PASSED (**4,272,561 gas**).
- **Accurate Gas-Limit Classification & Origin Reconciliation**:
  - **Live Diana EVM Block Gas Limit**: **`500,000,000 gas`** (queried via live JSON-RPC `eth_getBlockByNumber("latest", false)`).
  - **QoreChain SDK Maximum Transaction Limit**: **`30,000,000 gas`** (`EVM_TX_MAX_GAS_DEFAULT` in `@qorechain/sdk`).
  - **Local Hardhat Test Node Default Limit**: **`30,000,000 gas`** (`hardhat: { chainId: 31337 }`).
  - **Conclusion**: The 30,000,000 threshold represents the **per-transaction execution cap enforced by `@qorechain/sdk`** and the default local test harness, **NOT** the live Diana block gas limit (which is 500,000,000). The worst-case V2 batch consumes only **14.2%** of the SDK transaction cap (85.8% headroom) and less than **0.9%** of the Diana block limit.
  - *Note: These figures reflect local Hardhat execution measurements under the EVM 9800 configuration; they are not live Diana transaction receipts.*

---

## OreVeil V2: Key Identity & On-Chain Parity Verification Ledger
- **Status**: `VERIFIED_ON_DIANA` / `VERIFIED_FROM_SOURCE`
- **1. ML-KEM-1024 On-Chain Registry Parity & Cosmos Address Resolution**:
  - **Deployer EVM Address**: `0x7DE7d6CC73002f44A76334392555C9A4dDc0B561`
  - **Canonical Cosmos Address**: `qor10hnadnrnqqh5ffmrxsuj24wf5nwupdtp0zw8kt` (derived via `@qorechain/sdk` `evmToQor()`).
  - **Address Discrepancy Reconciliation**:
    - The string `qore109x8026w9e3g8g82c3c9e6d0a0684z98a0k8t4` from earlier conversation notes had an invalid HRP (`qore` instead of `qor`) and an invalid checksum. Calling `qorToEvm` throws `Invalid checksum`, and querying Diana REST returns code 3 `decoding bech32 failed`. It was an erroneous manual string and was never present in repository code.
    - The true, SDK-derived, and registered address is `qor10hnadnrnqqh5ffmrxsuj24wf5nwupdtp0zw8kt`.
  - **Local Key**: `deployments/sequencer-kem-key.json`
  - **Encapsulation Key Size**: 1,568 bytes (NIST FIPS 203 Category 5)
  - **SHA-256 Fingerprint**: `d1f9a74d0c44f6834dc0f5763c145bc3c07dd09b1033238a32a469301980f236`
  - **Keccak-256 Fingerprint**: `0x58b89cf2e09ab9defcab9a3576ad66612ebf99c3db9792073494fe3337623982`
  - **Live Diana Query**: Queried `https://api-testnet.qore.host/qorechain/pqc/v1/kem/qor10hnadnrnqqh5ffmrxsuj24wf5nwupdtp0zw8kt`
  - **On-Chain Registered Height**: Block `#10372805`
  - **On-Chain Algorithm**: `mlkem1024` (Algorithm ID: `2`)
  - **Registry Match**: **100% bit-for-bit parity confirmed (`match: true`)**.
- **2. ML-DSA-87 Identity & Key Selection Resolution**:
  - **Target Deployer EVM Address**: `0x7DE7d6CC73002f44A76334392555C9A4dDc0B561`
  - **On-Chain PQC Registry (`0x...0a02`) Public Key Hash**: `0x4be854456127617ce58f5e3e4bc532f2a8bc9aacf74942f817cec95c790e6629`
  - **Local Matching Key**: `deployments/account-pqc-key.json` (Public key: 2,592 bytes, Secret key: 4,896 bytes, Keccak-256 hash matches `0x4be85445...` exactly).
  - **Historical V1 Key**: `deployments/sequencer-key.json` (Keccak-256 hash: `0x2abce68b39fd12372005ee91575420a36d7692521b1136a0d229d94b3cc65917`).
  - **Defect Resolution**:
    - Removed silent fallback to `deployments/sequencer-key.json` across `scripts/lib/preflightCheck.ts`, `scripts/lib/withdrawalTreePipeline.ts`, and `scripts/lib/offchainPipeline.ts`.
    - V2 pipeline now strictly defaults to `deployments/account-pqc-key.json` and fails closed with an actionable error if missing or if the key does not match the on-chain registered identity.
- **3. Deployment Readiness Gate & EVM Window Status**:
  - **Status**: `BLOCKED_BY_EXTERNAL_PREREQUISITE`
  - **Authoritative EVM Authorization Window Query**:
    - **Query Timestamp**: `2026-11-26T20:49:52.000Z`
    - **Current Diana Block Height**: `#10809425`
    - **Current Window Status**: `EXPIRED` (`found: true`, `live: false`)
    - **Opened Height**: `#10527759`
    - **Expiry Height**: `#10545039`
    - **Remaining Blocks**: `0`
    - **Window History Reconciliation**: Block `#10398687` (expired `#10413087`) was the earlier window opened in Phase 3. Block `#10527759` (expired `#10545039`) was the refreshed window. The latest on-chain status is expired at `#10545039`.
  - **Hardhat Deployment Configuration**:
    - Network name in `hardhat.config.ts`: `diana` (URL: `https://evm-testnet.qore.host`, chainId: `9800`).
    - Verified deployment command: `npx hardhat run scripts/deploy-settler.ts --network diana`.
  - **Trusted Fee Vault Configuration**:
    - The fee vault address (`0x7DE7d6CC73002f44A76334392555C9A4dDc0B561`) is the **intended deployment configuration** to be called via `settler.setTrustedFeeVault(...)` post-deployment.
    - Since V2 has NOT yet been deployed, the fee vault is **NOT** currently configured on-chain.
  - **Deployment Artifact Isolation**:
    - Target: `deployments/diana-v2.json` (does not exist yet).
    - Historical V1 metadata: `deployments/diana.json` remains preserved and untouched.
  - **Preflight Enforcements**: `scripts/deploy-settler.ts` incorporates preflight checks requiring Diana chain ID 9800, >= 5 QOR balance, verified PQC key parity, and active EVM authorization window before broadcasting.

---

## OreVeil V2: Release Verification Classification & Architectural Limitations Ledger

### 1. Locally Verified (`VERIFIED BY TEST` / `VERIFIED FROM SOURCE`)
- **Compilation**: Clean compilation with 0 errors via `npx hardhat compile`.
- **Type Checking**: Strict TypeScript validation with 0 errors via `npx tsc --noEmit`.
- **Safe Unit & Regression Suite**: 412 passing tests, 53 pending (due to live read-only skips), 0 failing across all 25 unit test suites in a single unified execution.
- **Gas Capacity Benchmark**: Measured gas across $N=10 \dots 256$ accounts. Base case: 1,836,556 gas (25,156B calldata). Worst case: 4,272,561 gas (29,188B calldata). Both strictly below the 5,000,000 gas test limit and well below the 30M SDK per-tx limit.
- **Local Deployment Gate**: Verified that `scripts/deploy-settler.ts` audits preflight conditions, checks chain ID 9800, verifies deployer solvency, verifies PQC key parity, halts if the EVM authorization window is expired, and targets `deployments/diana-v2.json`.

### 2. Live Diana Verified (`VERIFIED ON DIANA`)
- **Chain Identity & RPC Connectivity**: Live EVM RPC `https://evm-testnet.qore.host` connected, chain ID 9800 confirmed, block height > 10,800,000.
- **Deployer Account & Solvency**: Deployer address `0x7DE7d6CC73002f44A76334392555C9A4dDc0B561` holds 10,186.71 QOR.
- **On-Chain PQC Key Registration**: Verified on Diana precompile `0x0000000000000000000000000000000000000a02` that deployer public key hash is `0x4be854456127617ce58f5e3e4bc532f2a8bc9aacf74942f817cec95c790e6629`, matching local `deployments/account-pqc-key.json`.
- **On-Chain ML-KEM-1024 Registration**: Verified via Diana Cosmos REST endpoint `/qorechain/pqc/v1/kem/qor10hnadnrnqqh5ffmrxsuj24wf5nwupdtp0zw8kt` at registered block height `10372805` matching `deployments/sequencer-kem-key.json` fingerprint `0x58b89cf2...`.
- **Historical V1 Bytecode & Transactions**: Confirmed live contract `0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44` executes historical V1 batches and withdrawals.

## OreVeil V2 Live Diana Deployment Ledger (Stages 1–5 Complete)

- **Contract Address (V2):** `0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0` (`deployments/diana-v2.json`)
- **Deployer / Owner / Sequencer / FeeVault / Refund Address:** `0x7DE7d6CC73002f44A76334392555C9A4dDc0B561` (`qor10hnadnrnqqh5ffmrxsuj24wf5nwupdtp0zw8kt`)
- **Pre-Stage 1 Unscoped EVM Window Tx:** `5EE474655A9DB3C59D15A1B5F3196B5A3B2CA14E544C1BD234D09A091DB5C285` (Block `#10844430`)
- **Stage 2 Deploy Tx:** `0x0aaccde6140f23f4004b518cd5a78df087859b96d84af3886dd9027ff7d3e45f` (Block `#10845301`, `gasUsed: 4,445,688`)
- **Stage 3 Scoped Window Tx:** `790583A8FC691F450295D21DCE27A6965A87CF5DB5539556A602C6635106AA17` (Block `#10848748`, `allowedTargets: ["0x20451c81515e35ab3389d9344c06b2b9f36e8ee0"]`, confirmed counter reset `usedTxs = 0`, `usedValue = 0`)
- **Stage 4 Timing Tx (`600s` / `3600s`):** `0x96cd75500fb0b0c7d56b606f7f8f91e19b42977ce4a8b42524578c2849c4c094` (Block `#10849471`, `gasUsed: 34,510`)
- **Stage 4 Fee Vault Tx:** `0xc152b5d21d57b1e03751e3eb2c18006b9694efabaa267eab479b4e779fa0a68a` (Block `#10849473`, `gasUsed: 49,278`)
- **Stage 5 Sequencer Registration Tx (`10.0 QOR` bond):** `0xd8f6822619f528c2de0d7b721f94b1c7f343dde3d311c4cf272422eea7c9dc92` (Block `#10849785`, `gasUsed: 2,016,924`, `sequencerStatus = 1 (ACTIVE)`, `sequencerBond = 10.0 QOR`)
- **Post-Deployment Verifier (`scripts/verify-settler-v2.ts`):** `9/9 [PASSED]` on live Diana Testnet (`chainId: 9800`).

## OreVeil V2 Live Diana Lifecycle Receipts (`0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0` — Stages 1–2 Complete)

- **Stage 2 V2 Live Deposit (`depositNative`, `0.02 QOR`):**
  - Tx Hash: [`0x9e07a7b75ac81386ff1a28fc960f8c71ae981462395765afe5c22846cdada7d9`](https://explore.qore.network/tx/0x9e07a7b75ac81386ff1a28fc960f8c71ae981462395765afe5c22846cdada7d9)
  - Block: `#10862493` (`0xe0e83f42b07a6bfa2b82c5bb01232cc6b9c1476270913ee0bc1cb4f75c16ca0b`), `status: 1`, `gasUsed: 184,609`, `effectiveGasPrice: 126.5625 gwei`, `fee: 0.0233645765625 QOR`
  - Event: `Deposited(0x7DE7d6CC73002f44A76334392555C9A4dDc0B561, 0x0, 20000000000000000)`
- **Stage 2 V2 Live Batch `#1` Settlement (`settleBatch`, ML-DSA-87 via `0x...0a01`):**
  - Tx Hash: [`0x5b691f9e7bd802318b4abc22e5dcfe7a0407bb1986670b699be2be4e1c9a074b`](https://explore.qore.network/tx/0x5b691f9e7bd802318b4abc22e5dcfe7a0407bb1986670b699be2be4e1c9a074b)
  - Block: `#10862739` (`0x05ade3f6d1409faa8583e1445cffbbcdcaf79164d1b88775c4854e712bc1c2cc`), `status: 1`, `gasUsed: 1,750,000`, `effectiveGasPrice: 126.5625 gwei`, `fee: 0.221484375 QOR`
  - Cryptographic Verification: `4,627`B ML-DSA-87 signature verified on-chain by `0x...0a01` and independently locally via `@qorechain/qoresign` `pqVerify` (`true`); `143`B canonical V2 DA payload (`version: 2`, `feeVault: 0x7DE7d6CC...`, `depositCutoffBlockNumber: 10862718`, `postAccountCount: 1`, `marketsCount: 0`, `withdrawalsCount: 1`); `newStateRoot: 0x54cd92d56bfdcddc1d225dfbe20026368ca47d92ba91ac4a7ba49388f926e41e`, `withdrawalRoot: 0x738723376291e546fb9663f3bda6c0580ddd3ba9c4e11ff2ffb25fb25015b38d`, `dataHash: 0xf309739625c4ed881686186f25324f0ae612551676dff842a20e944e2068f117`.
- **Stage 2 V2 Live Merkle Withdrawal (`executeWithdrawal`, `0.01 QOR`, 7-field leaf, after `720s >= 600s` `challengeWindow`):**
  - Tx Hash: [`0x142b21df215894bbd0e6cb53fa3543e1c537407bef8e9b933b7695464b5b1bdc`](https://explore.qore.network/tx/0x142b21df215894bbd0e6cb53fa3543e1c537407bef8e9b933b7695464b5b1bdc)
  - Block: `#10863245` (`0xd616febf80751715a2d5acf819bd23e5e403f33d03ea57f459058dcddd5558c3`), `status: 1`, `gasUsed: 125,000`, `effectiveGasPrice: 126.5625 gwei`, `fee: 0.0158203125 QOR`
  - Event: `WithdrawalExecuted(1, 0, 0x7DE7d6CC73002f44A76334392555C9A4dDc0B561, 0x0, 10000000000000000)`
  - Replay Protection (`staticCall`): `executedWithdrawals(0x73872337...) === true`; duplicate submission strictly reverted with `WithdrawalAlreadyProcessed`.
  - Contract Balance Conservation: `10.0 QOR` bond + `0.02 QOR` deposit − `0.01 QOR` withdrawal = **`10.01 QOR`** exact.
- **Independent Live Watchtower Option-B + CometBFT + MPT Audit (`#10862490 .. #10863250`):**
  - Pinned two-source verified CometBFT checkpoint + 760-block `parentHash` chain + MPT receipt proofs + SQLite reconstruction:
  - `depositsIngested: 1`, `batchesVerified: 1`, `withdrawalsExecuted: 1`, `latestVerifiedBatchId: 1`, `latestVerifiedStateRoot: 0x54cd92d56bfdcddc1d225dfbe20026368ca47d92ba91ac4a7ba49388f926e41e`, **`integrityStatus: "HEALTHY_AND_VERIFIED"`**, `divergentBatches: []`, `continuity.valid: true`.
- **Portable Settlement Receipt (`oreveil-settlement-receipt-v1`, Batch `#1`):**
  - Artifact: `deployments/receipt-v2-batch1.json` generated directly from live Diana V2 Batch `#1` (`0x5b691f9e...`) & Withdrawal (`0x142b21df...`).
  - Verified both offline (`pqVerify` + V2 DA decode + 7-field Merkle proof) and against live Diana RPC (`batchStateRoots[1]`, `batchWithdrawalRoots[1]`, `batchDataHashes[1]`, `sequencerPublicKey`, `executedWithdrawals`) via `npx ts-node scripts/verify-settlement-receipt.ts deployments/receipt-v2-batch1.json`.
- **Path B Workshop Extensions (`VERIFIED BY TEST`):**
  - ML-DSA-44 L2 order authorization (`qledger-v1`, `1,312`B pk / `2,420`B sig, `requirePqOrderAuth=true` strict rejection of classical ECDSA), Canonical L2 Order Inbox (`sequencer/orderInbox.ts`), and Portable Settlement Receipts (`scripts/lib/settlementReceipt.ts`) verified in `test/unit/WorkshopExtensions.test.ts`.
- **Dependency Security Audit (`npm audit --json`, `2026-11-27`):**
  - `total: 45` (`critical: 0`, `high: 8`, `moderate: 11`, `low: 26`, `info: 0`) — transitive Hardhat/dev tooling advisories; `@qorechain/rdk` is present in `package.json` but unused (`0` imports).

### 3. Remaining Unverified / Deferred Live V2 Operations (Post-Hackathon Scope)
- **Live V2 Multi-Asset ERC-20 FBA Trade Fills:** Live Batch `#1` had `marketsCount = 0` (native QOR deposit + withdrawal custody). Full ML-KEM-1024 + FBA trade matching is verified locally in Hardhat (`V2EndToEnd.test.ts`, `LocalAcceptance.test.ts`, `MatchingEngine.test.ts`) and via live Diana `staticCall` (`live-demo-run.ts --v2 --mldsa-orders --dry-run`).
- **Live V2 On-Chain Fraud Challenges (`challengeBatch` / `challengeStateTransition`):** Verified locally in Hardhat (`WatchtowerAutoChallenge.test.ts`, `LocalAcceptance.test.ts`); not broadcast on live Diana (would permanently halt active V2 sequencer).
- **Live Dedicated Challenger Identity & Diana PQC Multisig Governance:** `OREVEIL_AUTO_CHALLENGE` defaults to `false` (monitoring-only); transferring `Ownable` admin control to a Diana PQC multisig is deferred post-hackathon.

### 4. Explicit Architectural & Cryptographic Boundaries
- **Optimistic Validium / State-Anchor Architecture:** OreVeil V2 anchors state roots, withdrawal roots, and full DA (`daPayload`) via EVM calldata in `OreVeilSettler.sol`. Although `@qorechain/rdk` is listed in `package.json`, it is **not** imported or used anywhere in the protocol; OreVeil does not claim Cosmos `x/rdk` native blob DA.
- **Trader Authentication vs. Batch Authentication:** L1 batch commitments (`settleBatch`) and native QoreChain authorization windows require **ML-DSA-87** (NIST FIPS 204). Order payloads support both `ECDSA` (classical EIP-712, default in `OffchainRollupPipeline.sealOrders`) and `MLDSA` (`signOrderMLDSA`). Never characterize EIP-712 trader signing as post-quantum.
- **Matching-Optimality Trust Assumption:** The off-chain sequencer is trusted to compute uniform-price clearing honestly over ML-KEM-1024 encrypted orders. On-chain fraud proofs verify DA conservation, nonces, deposits, fees, clearing-price quote arithmetic, state transitions (`<= 256` accounts), and withdrawal backing, not clearing-price global optimality.
- **Irreversible `HALTED` State & `UNBONDING_DELAY`:** Once `sequencerStatus` enters `HALTED` (via fraud challenge, `emergencyShutdown()`, or `haltOfflineSequencer()`), there is **no on-chain unhalt or sequencer re-registration** path on that contract instance.
- **Watchtower RPC & Out-of-Band Checkpoint Assumption:** Watchtowers verify CometBFT commits + `ValidatorSet.Hash()` + bisection from a pinned out-of-band `wt_trusted_checkpoint` and check EVM `transactionsRoot`/`receiptsRoot` MPT tries; on Diana RPC nodes where `eth_getRawTransactionByHash` / `debug_getRawReceipts` are unsupported, initial receipt/tx completeness assumes honest RPC or multi-RPC corroboration (`requireSecondaryEvm`).

---
