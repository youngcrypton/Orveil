# OreVeil Formal Threat Model & Cryptographic Security Architecture

This document provides a formal security analysis, mathematical proof suite, and attack-vector mitigation matrix for the **OreVeil Post-Quantum Frequent Batch Auction (FBA) Rollup** under the approved V2 Architecture Decision Record (**On-Chain Optimistic Fraud Protection + Custom EVM Calldata DA + Single 10 QOR Sequencer Bond**).

> **Implementation Status Note:** Legacy V1 (`0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44`) remains archived in `deployments/diana.json`. **OreVeil V2 (`0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0`) is live on QoreChain Diana Testnet (`deployments/diana-v2.json`), configured (`challengeWindow = 600s`, `livenessTimeout = 3600s`, `trustedFeeVault = 0x7DE7d6CC73002f44A76334392555C9A4dDc0B561`), sequencer-registered (`10.0 QOR` bond, `0x...0a02` ML-DSA-87 parity), and end-to-end verified across live Deposit (`#10862493`), ML-DSA-87 Batch `#1` `settleBatch` (`#10862739`), `600s` challenge-window maturity, and 7-field Merkle Withdrawal (`#10863245`).** Note: `watchtower-v2.db` is a gitignored operator SQLite database excluded from fresh clones; read-only Watchtower checks support isolated SQLite targets via `--db <path>`. Live automated Watchtower fraud-challenge broadcasting (`OREVEIL_AUTO_CHALLENGE=false` default) and live Diana ERC-20 multi-batch trade fills (`Batches 2–6`) remain deferred pending explicit operator authorization.

---

## 1. System Boundary, Trust Model & Security Parameters

OreVeil separates order dissemination, execution, state commitment, and asset custody into discrete trust boundaries:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                            OreVeil Trust Boundary                           │
│                                                                             │
│   UNTRUSTED CLIENT DOMAIN               TRUSTED ENCLAVE / SEQUENCER         │
│   ┌─────────────────────┐               ┌─────────────────────────────────┐ │
│   │ Client Order SDK    │               │ Matching Engine (FBA Epochs)    │ │
│   │ • Key: ML-KEM-1024  │──Ciphertext──▶│ • Decapsulates Shared Secret    │ │
│   │ • AES-256-GCM Enc   │  (1,568 B)    │ • Clears at Uniform Price       │ │
│   └─────────────────────┘               │ • Computes State Deltas         │ │
│                                         └────────────────┬────────────────┘ │
│                                                          │                  │
│                                                          ▼                  │
│   LAYER 1 VERIFICATION & ESCROW (DIANA EVM)   COMMITMENT PIPELINE           │
│   ┌────────────────────────────────────────┐  ┌───────────────────────────┐ │
│   │ OreVeilSettler.sol V2 (0x20451C81...)  │  │ NIST FIPS 204 (ML-DSA-87) │ │
│   │ • Precompile 0x...0a01 (PQC Verifier)  │◀─│ • 2,592-byte Public Key   │ │
│   │ • Precompile 0x...0a02 (PQC Status)    │  │ • 4,627-byte Signature    │ │
│   │ • Multi-Asset Vault (QOR + ERC-20s)    │  └───────────────────────────┘ │
│   │ • 7-Field Merkle Egress & Slashing     │                                │
│   └────────────────────────────────────────┘                                │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 1.1 Cryptographic Parameters

| Parameter | Standard | Dimensional Bound | NIST Security Level | Classical Security | Quantum Security |
| :--- | :--- | :--- | :---: | :---: | :---: |
| **Batch Digital Signatures** | NIST FIPS 204 (ML-DSA-87) | Public Key: 2,592 B<br>Signature: 4,627 B | **Category 5** | $\ge 256$ bits | $\ge 256$ bits |
| **Opt-In Trader Auth** | NIST FIPS 204 (ML-DSA-44 `qledger-v1`) | Public Key: 1,312 B<br>Signature: 2,420 B | **Category 2** | $\ge 128$ bits | $\ge 128$ bits |
| **Key Encapsulation** | NIST FIPS 203 (ML-KEM-1024) | Public Key: 1,568 B<br>Ciphertext: 1,568 B | **Category 5** | $\ge 256$ bits | $\ge 256$ bits |
| **Symmetric Payload** | NIST SP 800-38D (AES-256-GCM) | Key: 32 B, IV: 12 B, Tag: 16 B | — | 256 bits | 128 bits (Grover) |
| **XOF Digest** | NIST FIPS 202 (SHAKE-256) | Variable digest length | — | 256 bits | 128 bits |
| **Commitment Hash** | Keccak-256 | Digest: 32 B | — | 256 bits | 128 bits |

---

## 2. Post-Quantum Settlement Invariant: Shor's Algorithm Resistance

### 2.1 Threat Scenario: Classical ECDSA Compromise
In an adversarial environment where an attacker operates a Fault-Tolerant Quantum Computer (FTQC) running Shor’s Algorithm to solve the Elliptic Curve Discrete Logarithm Problem (ECDLP):
$$Q = d \cdot G$$
Given public point $Q \in E(\mathbb{F}_p)$ on secp256k1, Shor’s algorithm extracts the scalar private key $d$ in polynomial time:
$$\mathcal{O}((\log p)^3)$$
With $d$, the adversary can sign arbitrary standard Ethereum transactions as the deployer account (`0x7DE7d6CC73002f44A76334392555C9A4dDc0B561`).

### 2.2 Mathematical Proof of OreVeil State Immunity
Even under complete recovery of the deployer's ECDSA private key $d$, the adversary **cannot alter the rollup state, forge a batch, or drain escrowed funds**.

#### Proof:
1. `OreVeilSettler.sol` exposes `settleBatch(...)` as the sole state transition gate:
   ```solidity
   function settleBatch(
       uint256 batchId,
       bytes32 prevStateRoot,
       bytes32 newStateRoot,
       bytes32 withdrawalRoot,
       bytes calldata daPayload,
       bytes calldata signature
   ) external;
   ```
2. `settleBatch(...)` enforces `sequencerStatus == ACTIVE`, `msg.sender == sequencerAddress`, sequential challenge-window finalization, `feeVault == trustedFeeVault`, `depositCutoffBlockNumber < block.number`, `postAccountCount <= MAX_CHALLENGEABLE_ACCOUNTS (256)`, computes `dataHash = keccak256(daPayload)` on-chain, and requires a valid ML-DSA-87 signature over the domain-separated V2 commitment digest:
   $$\text{Digest} = \text{keccak256}(\text{"OREVEIL\_FBA\_BATCH\_V2"} \parallel uint8(2) \parallel \text{block.chainid} \parallel \text{address(this)} \parallel \text{batchId} \parallel \text{prevStateRoot} \parallel \text{newStateRoot} \parallel \text{withdrawalRoot} \parallel \text{dataHash} \parallel \text{feeVault} \parallel \text{depositCutoffBlockNumber} \parallel \text{depositCutoffBlockHash} \parallel \text{postAccountCount})$$
3. Verification is delegated to the Diana precompile at `0x0000000000000000000000000000000000000a01`:
   $$(success, returnData) = \text{PRECOMPILE.staticcall}(\text{abi.encodeWithSelector}(\dots, \mathbf{pk}_{ML-DSA}, \sigma, \text{Digest}))$$
4. **Hardness of ML-DSA-87**: ML-DSA-87 relies on the **Module Learning With Errors ($\text{M-LWE}_{k,l,\eta}$)** and **Module Short Integer Solution ($\text{M-SIS}_{k,l,\gamma}$)** problems over the polynomial ring $R_q = \mathbb{Z}_q[X]/(X^{256} + 1)$ with $q = 8380417$, dimension $k = 8$, $l = 7$.
5. **Quantum Invariant**: Shor’s algorithm applies strictly to abelian group hidden subgroup problems (such as $\mathbb{Z}_p^\times$ and elliptic curve groups). It provides **no polynomial-time solution** to Shortest Vector Problems (SVP) or Closest Vector Problems (CVP) in Euclidean module lattices. The best known quantum algorithms (sieve algorithms such as BDGL16) require exponential time:
   $$2^{0.265 \cdot d + o(d)} \gg 2^{256} \text{ quantum operations}$$
6. **Conclusion**: An attacker holding the ECDSA transaction key cannot forge $\sigma \in \{0,1\}^{4627 \times 8}$. Any invalid $\sigma$ causes precompile `0x...0a01` to return `false`, triggering `revert InvalidMLDSASignature()` on line 172. The contract state remains immutable.

---

## 3. EVM Precompile Return-Length Spoofing & Zero-Byte Exploits

### 3.1 Vulnerability Analysis
In Ethereum Virtual Machine (EVM) semantics, executing a `STATICCALL` to an uninitialized address, a non-existent contract, or a precompile not implemented on the active chain ID produces:
- `success = true`
- `returnData = bytes(0)` (0 bytes length)

If a smart contract decodes `returnData` as `abi.decode(returnData, (bool))` without inspecting length, the EVM decodes missing calldata as default zero values (`false`), or in non-reverting ABI unpackers, may evaluate unconstrained memory words. On alternate networks or precompile migration paths, unchecked returns can lead to critical authorization bypass.

### 3.2 Defensive Invariant
`OreVeilSettler.sol` implements strict two-phase validation on lines 168–172:

```solidity
// Line 168-172: OreVeilSettler.sol
(bool success, bytes memory returnData) = PQC_PRECOMPILE.staticcall(
    abi.encodeWithSelector(
        IPQCVerifier.pqcVerify.selector,
        sequencerPublicKey,
        signature,
        abi.encodePacked(commitmentHash)
    )
);

// STRICT DEFENSE: Reject empty returns and verify exact 32-byte boolean word
if (!success || returnData.length != 32) revert PrecompileCallFailed();

bool isValid = abi.decode(returnData, (bool));
if (!isValid) revert InvalidMLDSASignature();
```

- **Invariant**: If `returnData.length != 32`, the transaction reverts with `PrecompileCallFailed()`.
- **Test Verification**: Covered in `test/unit/OreVeilSettler.test.ts` ("Test empty precompile return").
- **Diagnostic Note (`0x...0a02` `registerSequencer` / `scheduleKeyRotation`)**: On `PQC_STATUS_PRECOMPILE`, `OreVeilSettler.sol` checks `if (!success) revert PrecompileCallFailed()` and then executes `abi.decode(returnData, (bool, uint8, bytes, bool))`. On empty return data, `abi.decode` reverts safely (zero bypass risk), though with a generic ABI revert rather than `PrecompileCallFailed()`. Adding an explicit `returnData.length == 0` guard is tracked for a future V3 contract revision rather than redeploying the immutable Diana V2 contract.

---

## 4. Public Mempool MEV Mitigation: ML-KEM Encrypted Envelopes & FBA Ordering

### 4.1 Threat: Front-Running, Back-Running, and Sandwich Attacks
In continuous limit order books (CLOB) and AMMs, block builders and MEV searchers inspect mempool transactions, extract price-impact signals, and submit sandwich bundles:
$$\text{Tx}_{\text{front-run}} \longrightarrow \text{Tx}_{\text{victim}} \longrightarrow \text{Tx}_{\text{back-run}}$$
This extracts deterministic slippage from retail traders and introduces latency races (Priority Gas Auctions).

### 4.2 OreVeil Dual-Layer MEV Mitigation Architecture

#### Layer 1: Client-Side Lattice Encryption (In-Flight Sealing)
Traders construct orders locally using `client/orderClient.ts`:
1. Trader encapsulates an ephemeral symmetric key $K \in \{0,1\}^{256}$ against the sequencer's public lattice key $\mathbf{pk}_{KEM} \in \{0,1\}^{1568 \times 8}$:
   $$(c, K) \leftarrow \text{ML-KEM-1024.Encaps}(\mathbf{pk}_{KEM})$$
2. Trader encrypts plaintext trade payload $M$ using AES-256-GCM with Additional Authenticated Data (AAD):
   $$C = \text{AES-GCM-Enc}_{K}(M, \text{nonce}, \text{AAD})$$
   $$\text{AAD} = \text{protocolVersion} \parallel \text{chainId} \parallel \text{epochId} \parallel \text{settlerAddress} \parallel \text{kemKeyFingerprint}$$
3. The envelope $(c, C, \text{nonce}, \text{tag})$ is broadcast to the sequencer.
4. **Security Property**: Zero public mempool visibility before matching. External searchers cannot observe order side (Buy/Sell), size, limit price, or asset pair while encrypted. Persistent inbox replay prevention is enforced by `CanonicalOrderInbox` (`UNIQUE(chain_id, settler_address, trader, order_nonce)`), while `unsealOrder` statelessly enforces `protocolVersion`, `expectedChainId`, `expectedSettlerAddress`, and `expectedEpochId` domain-binding checks prior to decryption and verifies inner/outer epoch parity after decryption.

#### Layer 2: Frequent Batch Auction (Discrete-Time Uniform Price Clearing)
1. Orders accumulate over discrete auction epochs $[t_0, t_0 + \Delta t]$.
2. The sequencer decapsulates envelopes at epoch close:
   $$K \leftarrow \text{ML-KEM-1024.Decaps}(c, \mathbf{sk}_{KEM})$$
3. Aggregate demand curve $D(p)$ and supply curve $S(p)$ are constructed.
4. A single **Uniform Clearing Price** $p^*$ is derived:
   $$p^* = \arg\max_p \min(D(p), S(p))$$
5. **Security Property & Boundary**: Every filled order within the epoch executes at the identical price $p^*$, eliminating intra-batch price discrimination among matched fills for a compliant sequencer. However, OreVeil does not eliminate all possible sequencer-level MEV (for instance, private order omission or clearing optimality over sealed bids remains a single-sequencer trust assumption as documented in Section 9.3).

---

## 5. Sequencer Withholding, Data Censorship & Trustless L1 Merkle Exits

### 5.1 Threat: Rogue or Offline Sequencer
If the sequencer goes offline, censors a specific trader, or refuses to submit batches, user capital could be permanently locked inside the Layer 1 vault.

### 5.2 Defensive Invariant: Unilateral Merkle Proof Withdrawal
OreVeil implements trustless exits directly on Diana Layer 1 in `OreVeilSettler.sol:executeWithdrawal(...)`.

```
Trader holds balance in Rollup Batch #k
             │
             ▼
Extract Merkle inclusion proof:
proof = [hash_sibling_1, hash_sibling_2, ..., root]
             │
             ▼
Direct L1 EVM Call (No Sequencer Required):
OreVeilSettler.executeWithdrawal(batchId, index, recipient, asset, amount, proof)
             │
             ▼
Verified against on-chain batchWithdrawalRoots[batchId]
             │
             ▼
Vault disburses 100% of escrowed QOR / ERC-20 tokens directly to recipient
```

- **Invariant**: The sequencer cannot revoke, freeze, or censor withdrawals once a batch is settled on L1.
- **On-Chain Proof**: Verified on Diana Testnet in Block `#10494588` (Tx: [`0xad360100c3257eeba220a18528f33cee7f604d1e14f3acd8f7d172acbdffb15f`](https://explore.qore.network/tx/0xad360100c3257eeba220a18528f33cee7f604d1e14f3acd8f7d172acbdffb15f)).

---

## 6. Multi-Asset Replay Prevention & Checks-Effects-Interactions

### 6.1 Threat: Cross-Chain, Cross-Asset, or Double-Spend Replays
If a Merkle withdrawal leaf is valid for Batch #2 on Diana, an attacker might attempt to:
1. Re-submit the identical proof on Diana to withdraw twice (Double Spend).
2. Submit the Diana proof to a secondary testnet or mainnet deployment (Cross-Chain Replay).
3. Swap `assetAddress` from low-value token to high-value token (Asset Substitution).

### 6.2 Cryptographic Leaf Domain Separation (V2)
Local `OreVeilSettler.sol` enforces strict 7-dimensional ABI-encoded domain separation for all V2 withdrawal leaves:
$$\text{Leaf} = \text{keccak256}(\text{abi.encode}(\text{block.chainid}, \text{address(this)}, \text{batchId}, \text{withdrawalIndex}, \text{recipient}, \text{assetAddress}, \text{amount}))$$

```solidity
bytes32 leaf = keccak256(
    abi.encode(
        block.chainid,
        address(this),
        batchId,
        withdrawalIndex,
        recipient,
        asset,
        amount
    )
);
```
*(Note: Legacy V1 deployed at `0xc6dCB...` uses the 5-field `abi.encodePacked` leaf.)*

### 6.3 Checks-Effects-Interactions Ordering
To neutralize reentrancy exploits and double-spend race conditions, the storage state mutation occurs **strictly prior to external asset transfers**:

```solidity
// Line 213-214: OreVeilSettler.sol (MUST occur before external transfer)
if (executedWithdrawals[leaf]) revert WithdrawalAlreadyProcessed();
executedWithdrawals[leaf] = true;

// Funds disbursement occurs only AFTER storage commitment
if (asset == address(0)) {
    (bool sent, ) = recipient.call{value: amount}("");
    if (!sent) revert NativeTransferFailed();
} else {
    IERC20(asset).safeTransfer(recipient, amount);
}
```

- **Live Testnet Invariant**: On-chain second submission strictly reverted with `WithdrawalAlreadyProcessed()`. Verified in `test/integration/LiveWithdrawalRun.test.ts` (Suite 4.3).

---

## 7. Independent Watchtower Auditing, Challenge Window & Slashing Conditions

### 7.1 Threat: State Divergence / Invalid Transitions / Offline Sequencer
The sequencer could attempt to anchor an invalid state transition, malformed DA payload, invalid `withdrawalRoot`, or replayed fill nonce while providing a valid signature, or go offline indefinitely.

### 7.2 Defensive Layer: Autonomous Watchtower Replay & On-Chain Challenge (Local V2)
`watchtower/watcher.ts` operates as an independent sentinel node:
1. Authenticates finalized height via a pinned out-of-band CometBFT trusted checkpoint (`wt_trusted_checkpoint` + `wt_verified_blocks`) and verifies EVM `transactionsRoot` / `receiptsRoot` MPT inclusion across fetched block payloads.
2. Replays state transitions from L1 `daPayload` calldata using `WatchtowerIndependentLedger` (enforcing monotonic sequence continuity, conservation, Model A fill nonces, explicit `V1_READONLY` vs `V2_ACTIVE` state-root algorithms, and `postAccountCount` parity).
3. **V2 On-Chain Enforcement (Deployed Live on Diana V2 `0x20451C81...`; Fraud Challenges Verified Locally in Hardhat):**
   - Withdrawals are gated behind `challengeWindow` (`600s`, `block.timestamp >= batchTimestamps[batchId] + challengeWindow` and `!batchChallenged[batchId]`), with permissionless execution once matured (verified live in Block `#10863245`).
   - Upon detecting deterministic fraud, Watchtower or any observer calls `challengeBatch(...)` (Reasons `1`–`5`) or `challengeStateTransition(...)` (Reasons `6`–`7`) on `OreVeilSettler.sol`, rolling back `latestBatchId` / `latestStateRoot` / `lastDepositCutoffBlock`, permanently halting the sequencer (`HALTED`), and slashing the `10 QOR` bond (50% challenger reward, 50% `0x...dEaD` burn).
   - If the sequencer stops operating past `livenessTimeout`, anyone can call `haltOfflineSequencer()`.
4. **Automated Challenge Lifecycle & Role Separation (`watchtower/autoChallenger.ts` + `watchtower/watcher.ts`)**:
   - **Automatic Fraud Detection**: Always active during `syncAndVerifyFromChain()` / `processBatchWithDeposits()`; logs `FRAUD_DETECTED` and persists `wt_fraud_alerts`. RPC/CometBFT/MPT failures abort sync without generating false fraud alerts.
   - **Automatic Proof Preparation**: `evaluateAndSubmitChallenges()` classifies provable fraud (`challengeBatch` vs `challengeStateTransition`), resolves `prevAccounts` / `depositLog` slice / `priorDaPayload`, checks `latestBatchId`, `!batchChallenged`, open `challengeWindow`, `dataHash` parity, and runs `.staticCall(...)` before any broadcast.
   - **Automatic Challenge Submission (Opt-In Only)**: Disabled by default. Requires `OREVEIL_AUTO_CHALLENGE=true` (`autoChallengeEnabled: true`), a dedicated `OREVEIL_CHALLENGER_PRIVATE_KEY` (`challengerSigner`) separate from the sequencer address that supports deterministic local `signTransaction()` (`sendTransaction()` fallback is disabled in production), funded with dynamic balance `txMaxCost + 20%` safety margin (floored at `>= 1.0 QOR`), with its own registered ML-DSA-87 key and active Diana EVM authorization window (`remainingBlocks`, `remainingTxs`, `remainingValue >= ceil(txMaxCost / 10^12)` matching the exact `type: 0` tx `gasLimit` and `gasPrice`, target scope). Uses a durable pre-broadcast outbox (`RESERVED` -> `SIGNED_OUTBOX` -> `BROADCAST_PENDING` -> `CONFIRMED`/`EXTERNALLY_CHALLENGED`) storing only public transaction fields (`tx_to`, `tx_data`, `tx_gas_limit`, `tx_gas_price`, `nonce`, `tx_hash` — never raw signed bytes or keys) for deterministic reconstruction on restart, checks both `latest` and `pending` nonces to avoid allocating a new nonce on ambiguous outcomes, verifies `BatchChallenged` and `SequencerSlashed` attribution on our `challengerAddress`, and retries transient RPC/nonce errors with bounded exponential backoff. Note: SQLite `BEGIN IMMEDIATE` locking coordinates concurrent workers/processes sharing the same SQLite DB on a single host; separate Watchtower machines with separate local SQLite databases do not share distributed locking.
   - **Cases Requiring Operator Intervention**: `AUTO_CHALLENGE_DISABLED` (default monitor-only mode), unprovable findings (`MISSING_DA_PAYLOAD`, `CUTOFF_HISTORY_UNAVAILABLE`, `V1_READONLY`), expired `challengeWindow`, exhausted retry/tx budget, or challenger funding/EVM-window exhaustion.

---

## 8. Comprehensive Threat Matrix & Evidence Cross-Reference Table

| # | Threat Vector | Severity | Mitigation Mechanism | Implementation Source | Test Verification Suite | Live Diana Proof / Tx Hash |
| :-: | :--- | :---: | :--- | :--- | :--- | :--- |
| **1** | **Classical Key Compromise (Shor's Algorithm)** | **CRITICAL** | State commitments locked behind NIST FIPS 204 (ML-DSA-87, 4,627-byte sig) via Precompile `0x...0a01` & `0x...0a02`. Classical ECDSA key cannot forge batches. | [`contracts/OreVeilSettler.sol`](contracts/OreVeilSettler.sol) | `test/unit/OreVeilSettler.test.ts`<br>`test/integration/V2EndToEnd.test.ts` | V2 Batch `#1`: [`0x5b691f9e...`](https://explore.qore.network/tx/0x5b691f9e7bd802318b4abc22e5dcfe7a0407bb1986670b699be2be4e1c9a074b) (`#10862739`) |
| **2** | **Precompile Empty-Return Spoof** | **HIGH** | Strict `returnData.length == 32` check prevents zero-byte staticcall authorization bypass on uninitialized addresses. | [`contracts/OreVeilSettler.sol`](contracts/OreVeilSettler.sol) | `test/unit/OreVeilSettler.test.ts` | Diana Precompile `0x0000000000000000000000000000000000000a01` active on chainId 9800 |
| **3** | **External Mempool MEV / Front-Running** | **HIGH** | In-flight confidentiality via NIST FIPS 203 (ML-KEM-1024 + AES-256-GCM AAD) + discrete FBA epochs clearing at single Uniform Price ($p^*$). | [`client/orderClient.ts`](client/orderClient.ts)<br>[`sequencer/matchingEngine.ts`](sequencer/matchingEngine.ts) | `test/unit/OrderSealing.test.ts`<br>`test/unit/MatchingEngine.test.ts`<br>`test/unit/FuzzChaosEngine.test.ts` | Sequencer ML-KEM-1024 registered on Cosmos (`#10372805`): [`767C5941...`](https://explore.qore.network/tx/767C59413D80DA843CC11C2D81164267E0993625B93E70EAFF7D8BA21A4961B5) |
| **4** | **Sequencer Censorship / Halt** | **HIGH** | Non-custodial, permissionless Layer 1 Merkle exits via `executeWithdrawal(...)` after `600s` `challengeWindow` + `haltOfflineSequencer()` after `3600s`. | [`contracts/OreVeilSettler.sol`](contracts/OreVeilSettler.sol) | `test/integration/V2EndToEnd.test.ts`<br>`test/unit/Stage6CustodySafety.test.ts` | V2 Withdrawal (`#10863245`): [`0x142b21df...`](https://explore.qore.network/tx/0x142b21df215894bbd0e6cb53fa3543e1c537407bef8e9b933b7695464b5b1bdc) |
| **5** | **Double-Spend / Cross-Chain Replay** | **HIGH** | 7-field V2 ABI-encoded leaf (`chainId`, `settler`, `batchId`, `index`, `recipient`, `asset`, `amount`) + atomic Checks-Effects-Interactions locking. | [`contracts/OreVeilSettler.sol`](contracts/OreVeilSettler.sol)<br>[`scripts/lib/withdrawalTreePipeline.ts`](scripts/lib/withdrawalTreePipeline.ts) | `test/unit/WithdrawalTreePipeline.test.ts`<br>`test/integration/V2EndToEnd.test.ts` | Replay rejected on Diana V2 (`WithdrawalAlreadyProcessed()`) |
| **6** | **Silent State Divergence / Fraud** | **MEDIUM** | Autonomous Watchtower verifies canonical CometBFT `Header.Hash()` + quorum finality, `parentHash` continuity, receipt MPT proofs, and SQLite custody replay; challenges via `challengeBatch` / `challengeStateTransition`. | [`watchtower/watcher.ts`](watchtower/watcher.ts)<br>[`watchtower/autoChallenger.ts`](watchtower/autoChallenger.ts) | `test/unit/Watchtower.test.ts`<br>`test/unit/WatchtowerHardening.test.ts`<br>`test/unit/WatchtowerAutoChallenge.test.ts` | Live Diana Batch `#1` audited in operator DB (`VERIFIED_PROTOCOL_ACTIVITY_CATCHING_UP`, `0` fraud alerts); clean-clone `--db` isolation supported |
| **7** | **Gas Floor & Scoped Window Drift** | **LOW** | Enforces $\ge 100.0\text{ gwei}$ minimum consensus floor, `nativeOnly === false`, V2 `allowedTargets`, and Diana v3.2.9 `pqc_evm_window_used` monitoring. | [`scripts/lib/safetyGuards.ts`](scripts/lib/safetyGuards.ts)<br>[`watchtower/watcher.ts`](watchtower/watcher.ts) | `test/unit/SafetyGuards.test.ts`<br>`test/unit/ScopedEvmWindow.test.ts` | Scoped window `#10848748`: [`790583A8...`](https://explore.qore.network/tx/790583A8FC691F450295D21DCE27A6965A87CF5DB5539556A602C6635106AA17) |

---

## Live Diana RPC & CometBFT Trust Model (Empirically Verified)

Direct read-only probes of live QoreChain Diana Testnet (`#10438858`, `#10716445`, `#10716532`, `#10716637`) established the following facts:

1. **Consensus & Header Linkage (VERIFIED ON DIANA)**:
   - `https://api-testnet.qore.host/cosmos/base/tendermint/v1beta1/` is live (`rpc-testnet.qore.host` failed DNS `EAI_AGAIN` during probing).
   - At height `10716637`, 4/4 validator Ed25519 signatures (`338170843173 / 338170843173` voting power), `ValidatorSet.Hash()`, `CometBFT block_id.hash == evm.hash`, `CometBFT last_block_id.hash == evm.parentHash`, and `CometBFT header.app_hash == evm.stateRoot` all verified identically.
   - At height `10438858`, `CometBFT header.data_hash` matched `SimpleHashFromByteSlices([SHA256(txBytes)])` of the Cosmos `block.data.txs` payload.
2. **EVM Receipt & MPT Inclusion Boundaries (VERIFIED ON DIANA)**:
   - `eth_getBlockByNumber` exposes `stateRoot`, `transactionsRoot`, and `receiptsRoot`, and `eth_getBlockReceipts` returns JSON receipts.
   - `eth_getRawTransactionByHash` and `debug_getRawReceipts` return `-32601` (unsupported), and `eth_getProof` returns non-MPT 2-element proofs with `storageHash = 0x00...00`.
3. **Resulting Watchtower Verification Boundaries (A / B / C)**:
   - **Boundary A — Consensus & Header Finality (`CometBFT`)**: Cryptographically verifies validator-set transitions from an out-of-band `wt_trusted_checkpoint` (validating trusting period, clock drift, adjacent `next_validators_hash`, overlap skipping, and bisection), canonical 14-field `Header.Hash()`, and >= 2/3 precommit quorum binding `block_id.hash == evm.hash`, `last_block_id.hash == evm.parentHash`, and `header.app_hash == evm.stateRoot`.
   - **Boundary B — EVM Execution & Receipt/Tx Trie Authenticity (`MPT`)**: Reconstructs local EVM `transactionsRoot` and `receiptsRoot` MPT tries over fetched block txs/receipts (including EIP-7702 Type `0x04`) and verifies `BatchSettled.dataHash == keccak256(daPayload)`; raw log completeness from RPC still assumes non-colluding EVM RPC nodes, mitigated by secondary EVM RPC corroboration (`requireSecondaryEvm`).
   - **Boundary C — Off-Chain State Replay & Multi-Asset Custody (`SQLite`)**: Deterministically replays canonical V2 DA payloads, strict `(prevCutoff, cutoff]` verified deposit cutoffs (rejecting tip race/reorg drift via `resolveVerifiedDepositCutoffSnapshot`), `feeVault` accounting inside the ledger without double-counting, pending vs executed withdrawals, and `10.0 QOR` bond solvency. (`--db <path>` CLI override isolates test/evaluation DBs cleanly from `deployments/watchtower-v2.db`.)

---

## 9. V2 Account-State Proof Security & Known Protocol Boundaries

1. **V2 Account-State Root Construction**:
   - Accounts with `balance > 0` are strictly ordered ascending by `(uint160(trader), uint160(asset))` without duplicates.
   - Leaf hash: `keccak256(abi.encodePacked(uint8(0x00), "OREVEIL_ACCT_V2", trader, asset, balance))`.
   - Internal node hash: `keccak256(abi.encodePacked(uint8(0x01), minChild, maxChild))`.
   - Root commitment: `keccak256(abi.encodePacked("OREVEIL_STATE_ROOT_V2", accounts.length, merkleRoot))` (or `bytes32(0)` if empty).
   - **Completeness argument**: Because `0x00 || "OREVEIL_ACCT_V2"` leaves (88 bytes) are domain- and length-separated from `0x01` internal nodes (65 bytes) and `accounts.length` is committed into the final root, no subset, duplicate, or reordered account list can match `batchPrevStateRoots[batchId]` except under a `keccak256` collision.
2. **On-Chain `depositLog` Completeness**:
   - `depositNative()` and `depositERC20()` push monotonically block-ordered `DepositRecord` entries into `depositLog`. `challengeStateTransition()` enforces 4 boundary inequalities proving `[startDepositIdx, endDepositIdx)` is the exact, complete slice in `(prevCutoff, cutoff]`.
3. **Remaining Boundaries, Unmitigated Threats & Recovery Limitations**:
   - **Matching Optimality (`UNVERIFIED` on-chain; explicit sequencer trust assumption)**: `OreVeilSettler.sol` enforces DA conservation, nonces, deposits, fees, clearing-price quote math, state transitions, and withdrawal balance backing on-chain, but cannot verify uniform-price clearing optimality over ML-KEM-1024 encrypted orders without an explicit ZK validity circuit (`PROPOSED` future work).
   - **Trader Signing Boundary (3-Algorithm Separation):** Batch settlement anchoring (`settleBatch`) and QoreChain native `MsgOpenEVMWindow` authorization strictly require **ML-DSA-87**. Client order authentication in `client/orderClient.ts` supports self-authenticating **ML-DSA-44** (`qledger-v1` via `deriveL2AddressFromMLDSA44` / `signOrderMLDSA44`, enforceable via `requirePqOrderAuth: true`), **ML-DSA-87** (`signOrderMLDSA`), and backward-compatible classical EIP-712 `ECDSA`. Classical EIP-712 trader signatures do not provide post-quantum non-repudiation unless `MLDSA44` or `MLDSA` is selected.
   - **Irreversible `HALTED` State (No Unhalt / Re-Registration Path)**: Once `sequencerStatus` transitions to `HALTED` (via fraud challenge, owner `emergencyShutdown()`, or permissionless `haltOfflineSequencer()`), that `OreVeilSettler` instance cannot unhalt or register a replacement sequencer. Already-settled matured withdrawals continue via `executeWithdrawal`, and the sequencer bond (if unslashed) withdraws after `UNBONDING_DELAY` (`7 days`) once all tracked L1 liabilities reach zero.
   - **Dedicated Challenger Prerequisites**: `OREVEIL_AUTO_CHALLENGE` defaults to `false` (monitor-only). Automated live fraud challenging requires a separately funded `OREVEIL_CHALLENGER_PRIVATE_KEY` distinct from `sequencerAddress`, its own `0x...0a02` ML-DSA-87 registration, an active scoped EVM window, and at least one honest Watchtower remaining online during the `600s` `challengeWindow`.
   - **Bounded Account Capacity (`MAX_CHALLENGEABLE_ACCOUNTS = 256`)**: `settleBatch` enforces `postAccountCount <= 256` and exact consistency with `newStateRoot`, bounding `challengeStateTransition` calldata (25,156B base, 29,188B worst-case) and execution gas safely below Diana's `500,000,000` block gas limit and the `30,000,000` SDK per-tx limit (`1,836,556` base case to `4,272,561` worst-case gas; exact run metrics recorded in `test/unit/GasCapacityBenchmark.test.ts`).
   - **QoreX 1.2.5 Operational Compatibility Threats & Mitigations**:
     - *Default QOR-Only EVM Window Replacement (`nativeOnly = true`):* Opening a default QoreX 1.2.5 EVM window immediately replaces any active window with `nativeOnly = true`, blocking `depositNative`, `settleBatch`, and `executeWithdrawal`. Mitigated by `assertScopedEvmWindow(...)` in `scripts/lib/safetyGuards.ts`, `liveBroadcast.ts`, `vaultIngress.ts`, `merkleWithdrawalEgress.ts`, `live-v2-lifecycle.ts`, and `--force` replacement guard in `scripts/reopen-evm-window.ts`, plus Diana v3.2.9 `pqc_evm_window_used` monitoring in `watchtower/watcher.ts`.
     - *Out-of-Band Key Repair / Rotation Desync (`0x...0a02` vs `OreVeilSettler.sequencerPublicKey`):* `settleBatch` verifies signatures against `sequencerPublicKey` stored at registration, while `scheduleKeyRotation` requires `0x...0a02` to match the candidate key and enforces a 48-hour `ROTATION_DELAY`. Operators must never run QoreX Key Repair or key rotation out-of-band on the active sequencer account without synchronizing `scheduleKeyRotation` -> `48h` -> `activateKeyRotation`. Mitigated by read-only `0x...0a02` hash-parity and `rotationPending == false` checks in `scripts/lib/deploymentGuards.ts`, `scripts/verify-settler-v2.ts`, and `scripts/lib/preflightCheck.ts`.
   - **Post-Hackathon Governance Upgrade Path (Diana PQC Multisig):** Currently `Ownable.owner` is the single EOA `0x7DE7d6CC73002f44A76334392555C9A4dDc0B561` (timing parameters and `trustedFeeVault` are already permanently locked). Transferring `Ownable` admin control (`pause`, `setSupportedToken`, `emergencyShutdown`) to a Diana ML-DSA-87 multisig is deferred post-hackathon pending full EVM-lane multisig co-signing validation.

---

*OreVeil Protocol Formal Threat Model & Security Specification — Core Architectural Reference.*
