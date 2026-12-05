# OreVeil — System Architecture & Technical Specification
## Post-Quantum Frequent Batch Auction Execution & Optimistic Settlement Layer on QoreChain

- **Architecture Status**: `V2 DEPLOYED & REGISTERED ON DIANA (STAGES 1–7.8C IMPLEMENTED; BATCH #1 VERIFIED ON DIANA; BATCHES 1–5 VERIFIED LOCALLY)`
- **Target Network**: QoreChain Diana Testnet (`chainId: 9800`, Cosmos `qorechain-diana`)
- **Live V2 Settler Contract**: `0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0` (`deployments/diana-v2.json`; Historical V1 archived at `0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44`)
- **Core Primitives**: NIST FIPS 204 (ML-DSA-87 & ML-DSA-44), NIST FIPS 203 (ML-KEM-1024), NIST SP 800-38D (AES-256-GCM), EVM Precompiles `0x...0a01` & `0x...0a02`

> **Approved Architecture Decision Record (ADR):**
> 1. **Security Model:** On-Chain Optimistic Fraud Protection (`challengeWindow = 600s`, `livenessTimeout = 3600s`, deterministic `challengeBatch` Reasons `1`–`5` & `challengeStateTransition` Reasons `6`–`7`, and `haltOfflineSequencer` — deployed & configured on Diana V2).
> 2. **Settlement & DA:** Optimistic Execution & State-Anchor design with canonical EVM Calldata (`bytes calldata daPayload` in `OreVeilSettler.sol`, not `x/rdk` Native Blobs; `@qorechain/rdk` is listed in `package.json` but unused).
> 3. **Settlement Proof:** Optimistic Fraud Challenge System (not ZK/STARK).
> 4. **Bond Structure:** Single EVM Sequencer Bond (`REQUIRED_BOND = 10 ether` / `10 QOR` locked in `OreVeilSettler.sol` at `#10849785`).

---

## 1. System Topology Overview

OreVeil separates order ingestion, batch clearing, data availability, and on-chain verification into specialized architectural layers:

```mermaid
flowchart TD
    subgraph Clients ["Client Layer"]
        Trader["Trader Client\n(SDK / CLI)"]
        LP["Liquidity Provider"]
    end

    subgraph Sealing ["Confidential Ingestion Layer"]
        KEM["NIST FIPS 203 ML-KEM-1024\nEphemeral Key Encapsulation"]
        GCM["AES-256-GCM\nOrder Envelope Sealing"]
    end

    subgraph SequencerLayer ["Sequencer & Execution Layer (Off-Chain FBA)"]
        Inbox["Rollup Encrypted Inbox"]
        Decap["ML-KEM-1024 Decapsulation Pipeline"]
        FBA["Frequent Batch Auction Engine\n(Uniform Price Clearing)"]
        Tree["Merkle Tree Builder\n(State & Withdrawal Roots)"]
        Signer["ML-DSA-87 Batch Signer\n(FIPS 204 Dilithium-5)"]
    end

    subgraph L1Settlement ["QoreChain Diana Testnet (EVM 9800)"]
        DA["Data Availability\n(EVM Calldata daPayload)"]
        Contract["OreVeilSettler.sol\n(Vault, Challenge Window & Escrow)"]
        Precompile["Native Precompiles 0x...0a01 / 0x...0a02\n(pqcVerify & pqcKeyStatus)"]
    end

    subgraph Watchers ["Independent Watchtower Network"]
        Replay["Deterministic State Replayer\n(WatchtowerIndependentLedger)"]
        Dispute["On-Chain Challenger\n(challengeBatch Bond Slashing)"]
    end

    Trader & LP --> KEM
    KEM --> GCM
    GCM -->|"Sealed Envelopes (1568 bytes)"| Inbox
    Inbox --> Decap
    Decap --> FBA
    FBA --> Tree
    Tree --> Signer
    Signer -->|"settleBatch(..., daPayload, sig)"| Contract
    Contract -->|"staticcall(pubkey, sig, digest)"| Precompile
    Precompile -->|"returns true (32 bytes)"| Contract
    Contract -->|"BatchDataPublished + Calldata"| DA
    DA --> Replay
    Replay -.->|"State / DA Mismatch"| Dispute
    Dispute -.->|"challengeBatch()"| Contract
```

---

## 2. End-to-End Epoch Lifecycle (Sequence Diagram)

```mermaid
sequenceDiagram
    autonumber
    actor Trader as Trader
    participant Inbox as Encrypted Inbox
    participant Sequencer as OreVeil Sequencer
    participant Engine as FBA Matching Engine
    participant Settler as OreVeilSettler (Diana L1)
    participant Precompile as Precompile 0x...0a01 (pqcVerify)

    Note over Trader,Settler: 1. Collateral Deposit
    Trader->>Settler: depositNative() or depositERC20(token, amount)
    Settler-->>Sequencer: Deposited Event (Credits L2 Balance)

    rect rgb(240, 248, 255)
        Note over Trader,Inbox: 2. Confidential Ingestion (Epoch t)
        Trader->>Trader: Encapsulate shared secret via ML-KEM-1024
        Trader->>Trader: Encrypt order parameters with AES-256-GCM
        Trader->>Inbox: Submit sealed order envelope (1,568 bytes)
    end

    rect rgb(255, 250, 240)
        Note over Sequencer,Engine: 3. Batch Clearing (Epoch Close)
        Sequencer->>Sequencer: Decapsulate envelopes using ML-KEM private key
        Sequencer->>Engine: Feed plaintext order book
        Engine->>Engine: Compute aggregate demand/supply curves
        Engine->>Engine: Derive Uniform Clearing Price
        Engine->>Engine: Fill matched volume; update state & withdrawal roots
        Sequencer->>Sequencer: Sign commitment digest with ML-DSA-87 (4,627 bytes)
    end

    Note over Sequencer,Precompile: 4. L1 Settlement (Calldata DA + Challenge Window)
    Sequencer->>Settler: settleBatch(batchId, prevState, newState, withdrawalRoot, daPayload, sig)
    Settler->>Precompile: staticcall(pqcVerify, pubkey, sig, commitmentHash)
    Precompile-->>Settler: returns true (32 bytes validated)
    Settler-->>Settler: Commit batchStateRoots, batchWithdrawalRoots, batchDataHashes, batchTimestamps

    Note over Trader,Settler: 5. Optimistic Exit (After CHALLENGE_WINDOW)
    Trader->>Settler: executeWithdrawal(batchId, index, recipient, asset, amount, merkleProof)
    Settler-->>Trader: Disburse funds to L1 address (if unchallenged & past CHALLENGE_WINDOW)
```

---

## 3. Component Deep Dive

### 3.1 Confidential Ingestion & Inbox Layer
To protect order contents from external mempool front-running prior to clearing:
1. **Key Encapsulation**: Uses NIST FIPS 203 (ML-KEM-1024). Trader generates an ephemeral 32-byte shared key $K$ and a 1,568-byte ciphertext $C$:
   $$(C, K) \leftarrow \text{ML-KEM-1024.Encaps}(pk_{\text{seq}})$$
2. **Authenticated Encryption**: The order payload is encrypted using AES-256-GCM with domain-bound Additional Authenticated Data (`protocolVersion || chainId || epochId || settlerAddress || kemKeyFingerprint`) and key $K$:
   $$\text{Envelope} = \langle C, \text{AES-GCM}_K(\text{OrderPayload}, \text{AAD}) \rangle$$
3. **Domain Binding vs. Persistent Replay Prevention**: `unsealOrder` statelessly validates AAD integrity and verifies caller-provided `expectedChainId` and `expectedSettlerAddress` prior to symmetric decryption, while persistent duplicate-nonce replay prevention across batches and restarts is enforced by `CanonicalOrderInbox` (`UNIQUE(chain_id, settler_address, trader, order_nonce)` in SQLite).

### 3.2 Frequent Batch Auction (FBA) Matching Engine
Instead of continuous time matching (which rewards latency arbitrage on visible order flow), OreVeil collects sealed orders over discrete epochs:
1. **Curve Construction**: Buy orders form a downward-sloping demand curve; sell orders form an upward-sloping supply curve.
2. **Uniform Clearing Price**: The intersection price $P^*$ is computed where aggregate executed volume is maximized.
3. **Execution & Settlement Boundary**: Every matched buyer and seller in a batch receives execution at the uniform price $P^*$ under deterministic tie-breaking, preventing intra-batch price slippage for compliant FBA batches. Uniform-price clearing optimality over encrypted orders is enforced off-chain by `matchingEngine.ts` (cross-checked by the Watchtower over revealed DA fills via deterministic arithmetic rules, rather than ZK-proven on-chain).

### 3.3 On-Chain Settlement Contract (`OreVeilSettler.sol`)
Deployed on QoreChain Diana Testnet (`chainId: 9800`):
- **Precompile Addresses**: Must strictly be declared in lowercase hex:
  ```solidity
  address public constant PQC_PRECOMPILE = 0x0000000000000000000000000000000000000a01;
  address public constant PQC_STATUS_PRECOMPILE = 0x0000000000000000000000000000000000000a02;
  ```
- **Sequencer Registration & Key Status**: `registerSequencer()` queries `0x...0a02` (`pqcKeyStatus(address) -> (bool registered, uint8 algorithmId, bytes memory pubkey, bool possessionProven)`), requiring `registered`, `algorithmId == 1` (ML-DSA-87), `possessionProven == true`, and `REQUIRED_BOND = 10 ether` (`10 QOR`).
- **Commitment Digest Construction** (`settleBatch` computes `dataHash = keccak256(daPayload)` on-chain and binds V2 header fields `feeVault`, `depositCutoffBlockNumber`, `depositCutoffBlockHash`, and `postAccountCount`):
  ```solidity
  bytes32 commitmentHash = keccak256(
      abi.encodePacked(
          "OREVEIL_FBA_BATCH_V2",
          uint8(2),
          block.chainid,
          address(this),
          batchId,
          prevStateRoot,
          newStateRoot,
          withdrawalRoot,
          dataHash,
          feeVault,
          depositCutoffBlockNumber,
          depositCutoffBlockHash,
          postAccountCount
      )
  );
  ```
- **Return Data Validation**: Enforces `returnData.length == 32` and checks decoded boolean.

### 3.4 Multi-Asset Vault & Optimistic Merkle Exit
- **Supported Assets**: Native `QOR` (mapped to `address(0)`, `18` decimals `aqor` on EVM; `1 uqor = 10^12 wei` at Cosmos boundary) and Diana testnet ERC-20s (`fUSD`, `fETH`, `fBTC`) with explicit decimal registration.
- **V2 Domain-Separated Leaf**:
  $$\text{Leaf} = \text{keccak256}(\text{abi.encode}(\text{block.chainid}, \text{address(this)}, \text{batchId}, \text{withdrawalIndex}, \text{recipient}, \text{assetAddress}, \text{amount}))$$
- **Permissionless Challenge-Window Exit (V2)**: `executeWithdrawal` requires `!batchChallenged[batchId]` and `block.timestamp >= batchTimestamps[batchId] + challengeWindow` (no privileged Watchtower approval gate).
- **Checks-Effects-Interactions**: Marks `executedWithdrawals[leaf] = true` before transferring assets.

### 3.5 Watchtower Replay & Optimistic Challenge Network
- **Data Availability (V2)**: The sequencer publishes canonical Version 2 `daPayload` (`83`-byte global header, `85`-byte minimum payload including `uint32 postAccountCount <= MAX_CHALLENGEABLE_ACCOUNTS (256)`, `93`-byte fill records with `uint128` fees, explicit `feeVault`, `depositCutoffBlockNumber < block.number`, and `depositCutoffBlockHash`) directly in `settleBatch` EVM calldata.
- **Deterministic Replay, Cutoff History, `Header.Hash()`, EIP-7702 MPT & Arch A+ Verification**: Watchtower nodes persist an independent SQLite ledger (`WatchtowerIndependentLedger`), anchor finality to a pinned out-of-band CometBFT trusted checkpoint verified against canonical 14-field CometBFT `Header.Hash()`, persist verified block headers in `wt_verified_blocks` (failing closed with `CUTOFF_HISTORY_UNAVAILABLE` / `CUTOFF_BLOCK_HASH_MISMATCH` if deposit cutoff history is missing or mismatched), verify EVM `transactionsRoot` / `receiptsRoot` MPT inclusion (including EIP-7702 Type `0x04` transactions, verified against live Diana block `#11018446`) using Architecture A+ JSON-RPC batching, and submit `challengeBatch(...)` (Reasons `1`–`5`) or `challengeStateTransition(...)` (Reasons `6`–`7`) if divergence occurs. Read-only UI consumers distinguish EVM challenge-window expiry (`CHALLENGE_WINDOW_ELAPSED_UNPROVEN_COMET`) from Watchtower v2 CometBFT-verified batches (`WATCHTOWER_COMET_VERIFIED`).
- **Sequential Finalization, On-Chain State-Transition Proofs, Slashing & Liveness (V2)**: Sequencer locks a single `10 QOR` (`10 ether`) EVM bond in `OreVeilSettler.sol`. Batch `N+1` cannot settle until Batch `N`'s `challengeWindow` has elapsed (`ChallengeWindowActive`). Anyone can call `challengeBatch(...)` (Reasons `1`–`5`) or `challengeStateTransition(...)` (Reason `6`: invalid `newStateRoot` / `clearingPrice` / `baseToken` / `buyerFee` / deposit / fill / fee-vault transition against on-chain `depositLog`; Reason `7`: unbacked withdrawal exceeding post-batch account balance) on `latestBatchId` within `challengeWindow`, rolling back `latestBatchId` / `latestStateRoot` / `lastDepositCutoffBlock`, permanently halting the sequencer (`HALTED`), and splitting the bond 50% challenger / 50% `0x...dEaD`. Anyone can call `haltOfflineSequencer()` if sequencer activity stalls past `livenessTimeout`.
- **Explicit V1 vs. V2 Account-State Root Isolation**: Off-chain modules (`AccountLedger`, `CustodyStore`, `WatchtowerIndependentLedger`) never silently apply V2 hashing to V1 contracts (`0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44`) and fail closed on unknown version selectors:
  - `V1_READONLY`: preserves legacy historical V1 Merkle hashing (`keccak256(trader, asset, balance)`).
  - `V2_ACTIVE`: sorts non-zero `(trader, asset)` balances in strict ascending `uint160` order (`<= 256` entries), domain- and length-separating leaves (`0x00 || "OREVEIL_ACCT_V2"`), internal nodes (`0x01`), and the final root (`"OREVEIL_STATE_ROOT_V2" || accounts.length || merkleRoot`, or `bytes32(0)` if empty).
- **Matching Optimality Boundary (`UNVERIFIED` on-chain)**: On-chain fraud proofs enforce DA conservation, nonces, deposits, fees, clearing-price quote consistency, state transitions, and withdrawal backing, while uniform-price matching optimality over ML-KEM-1024 sealed orders remains an explicit sequencer trust assumption (`PROPOSED` for future ZK validity circuit).

### 3.6 Multi-Batch Orchestration & Operational Readiness (Stages 7.5–7.8C)
- **Sequential Multi-Batch Orchestrator (`scripts/lib/batch2Orchestrator.ts` & `scripts/orchestrate-batch2.ts`)**: Designed to coordinate sequential live Diana execution (`Batches 2–6`) with fail-closed chain/contract/signer verification, parameter-bound human approval gates (EVM window opening, native deposits, and each `settleBatch`), automatic challenge-window waiting (`600s + buffer`), dynamic Diana fee-market pricing (`getCompliantGasParams` with `100 gwei` floor and hard `maxGasPriceWei` / per-batch & total QOR spending caps), post-settlement independent receipt verification, and idempotent `--resume` recovery from persisted per-batch state. *(Status: verified in local/operator tests and read-only Diana `--check-only` preflight; only Batch `#1` has been executed live on Diana Testnet to date.)*
- **Evidence-Based Watchtower Protocol-Activity Readiness (`Stage 7.8A`)**: Preflight requires live Watchtower worker liveness, SQLite integrity `HEALTHY_AND_VERIFIED`, zero gaps/parent breaks/non-V2 blocks/fraud alerts, unexpired CometBFT checkpoint, and full protocol-activity coverage (`wtVerifiedBatchId === onchainLatestBatchId`, matching `latestStateRoot`, `wtVerifiedBlock >= max(lastSettledBlock, lastDepositBlock, lastWithdrawalBlock)`, and verified absence of unindexed protocol events beyond `wtVerifiedBlock`). This safely distinguishes `VERIFIED_PROTOCOL_ACTIVITY_CATCHING_UP` (all protocol state cryptographically verified while catching up through empty blocks) from unsafe/stale Watchtower states.

---

## 4. Cryptographic Specifications & Dimension Reference

| Primitive | Standard | Public Key Size | Signature / Ciphertext Size | Verification Target |
| :--- | :--- | :---: | :---: | :--- |
| **ML-DSA-87** | NIST FIPS 204 | 2,592 bytes | 4,627 bytes | Native Precompile `0x...0a01` on Diana L1 (batch anchoring) |
| **ML-DSA-44** | NIST FIPS 204 | 1,312 bytes | 2,420 bytes | Client/Inbox `qledger-v1` verifier (opt-in trader auth) |
| **ML-KEM-1024** | NIST FIPS 203 | 1,568 bytes | 1,568 bytes | Sequencer Decapsulation Engine |
| **AES-256-GCM** | NIST SP 800-38D | N/A (256-bit key) | Variable + 128-bit tag (96-bit IV) | Client Sealing / Sequencer Unsealing |
| **Sign-Bytes** | QoreChain v2 | N/A | 32-byte SHA-256 digest | Protocol feature `pqc-sign-bytes-v2` |

---

## 5. Security Invariants & Defensive Safeguards

1. **Precompile Empty Return Trap**: Guarded against by requiring `returnData.length == 32`.
2. **Solidity Casing Trap**: Guarded against by using all-lowercase literal `0x0000000000000000000000000000000000000a01`.
3. **Q-Day Key Leak Resilience**: Even if an attacker compromises the operator's classical ECDSA key, they cannot forge state roots without the 4,627-byte ML-DSA-87 signature.
4. **Sequencer Withholding Defense**: Direct L1 deposits and trustless Merkle exit guarantees protect user capital even during sequencer outages.
