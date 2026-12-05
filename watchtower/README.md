# OreVeil Watchtower — Architecture & Operations Guide

> **Operational Status Notice:** Continuous daemon synchronization, operational health reporting, and concurrency locking are **implemented and unit-tested locally**, but **have not yet been live-soak-verified on QoreChain Diana Testnet**. Production synchronization, persistent daemon execution, and on-chain challenges require explicit human authorization.

---

## 1. Architecture Overview

The OreVeil Watchtower ([watcher.ts](watcher.ts), [autoChallenger.ts](autoChallenger.ts)) independently verifies QoreChain Diana L1 settlement without trusting a single RPC response:

- **CometBFT Finality (`authenticateFinalizedHeight`):** Verifies CometBFT validator-set hashes, >= 2/3 voting-power precommit quorum, canonical `Header.Hash()`, `appHash`, and trusting period against the pinned `wt_trusted_checkpoint`.
- **Historical Backward Anchoring (`anchorHistoricalHeadersFromTrustedCheckpoint`):** Links `wt_trusted_checkpoint.trusted_height` down to `startBlock` in bounded chunks, checking `parentHash` continuity and rejecting conflicting `v2` records via `persistAnchoredHeaderChecked()`.
- **Forward Synchronization (`syncSingleChunk`):** Verifies CometBFT finality at each chunk endpoint, walks `parentHash` continuity backwards across the chunk and across chunk boundaries (`prevChunkEndHash`), rebuilds Ethereum `transactionsRoot` and `receiptsRoot` MPTs, cross-checks `Deposited`, `BatchSettled`, and `WithdrawalExecuted` logs against MPT-verified receipts, replays DA payloads and FBA state transitions, and persists atomically via `runWtTx()` (`BEGIN IMMEDIATE ... COMMIT`).
- **Continuous Daemon (`startDaemon`):** Polls Diana for newly finalized blocks, computes the exact resume height via `getNextForwardScanBlock()` (`wt_sync_state.forward_synced_through`), prevents overlapping syncs via an in-process mutex (`WATCHTOWER_SYNC_IN_PROGRESS`) and single-instance PID lock (`<dbPath>.lock`, `WATCHTOWER_LOCK_HELD`), and wakes immediately on `SIGINT`/`SIGTERM` via an internal `AbortController`.

---

## 2. Operational Health States

`getWatchtowerReport()` separates **cryptographic integrity** (`integrityStatus`: `INITIALIZING | HEALTHY_AND_VERIFIED | DIVERGENT`) from **operational health** (`operationalStatus`):

| State | Meaning |
|---|---|
| `INITIALIZING` | Historical verification (`v1` -> `v2` reverification) or initial forward sync is incomplete. |
| `BACKWARD_ANCHORING` | Contiguous `v2` historical headers below `wt_trusted_checkpoint.trusted_height` are still being anchored. |
| `CATCHING_UP` | `v2` verified and RPC reachable, but `observedNetworkTip > syncedBlock`. |
| `SYNCED` | RPC reachable, `remainingLagBlocks === 0`, no unverified legacy records, and `integrityStatus === HEALTHY_AND_VERIFIED`. |
| `DEGRADED` | RPC tip is unreachable (`observedNetworkTip === null`), consecutive RPC failures >= threshold, network tip stalled >= `stallThresholdMs`, or checkpoint trusting period expired. |
| `DIVERGENT` | Cryptographic verification, `parentHash` continuity, MPT proof, or FBA state replay failed (`wt_fraud_alerts` recorded). |

An unavailable RPC endpoint sets `observedNetworkTip = null`, `remainingLagBlocks = null`, `syncComplete = false`, `verificationScope = "NETWORK_UNAVAILABLE"`, and `operationalStatus = "DEGRADED"` while preserving `lastObservedNetworkTip` and `lastObservedNetworkTipAt`.

---

## 3. CLI Commands & Configuration

| Command | Purpose |
|---|---|
| `npm run watchtower:health` | Read-only status check (`--health`); prints `WatchtowerReport` JSON and exits. |
| `npm run watchtower:once -- --db ./tmp-wt.db --chunk-size 100 --max-anchor-chunks 1 --max-chunks 1` | Isolated bounded one-shot pass on a custom SQLite file (leaves production `deployments/watchtower-v2.db` untouched). |
| `npm run watchtower:daemon` | Starts continuous polling daemon (`startDaemon()`). |

### Supported Flags & Environment Variables

| CLI Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--db <path>` | `OREVEIL_WATCHTOWER_DB` | `deployments/watchtower-v2.db` | Watchtower SQLite DB path (`--db` takes precedence over `OREVEIL_WATCHTOWER_DB`) |
| `--chunk-size <n>` | `OREVEIL_WATCHTOWER_CHUNK_SIZE` | `500` | Blocks per atomic chunk |
| `--max-chunks <n>` | `OREVEIL_WATCHTOWER_MAX_CHUNKS` | unlimited | Max total chunks per `--once` / pass |
| `--max-anchor-chunks <n>` | `OREVEIL_WATCHTOWER_MAX_ANCHOR_CHUNKS` | unlimited | Max backward-anchoring chunks per pass |
| `--max-rpc-rps <n>` | `OREVEIL_WATCHTOWER_MAX_RPC_RPS` | unlimited | Serialized RPC rate limit |
| `--rpc-batch-size <n>` | `OREVEIL_WATCHTOWER_RPC_BATCH_SIZE` | `25` | Blocks fetched per JSON-RPC batch |
| `--poll-interval <ms>` | `OREVEIL_WATCHTOWER_POLL_INTERVAL_MS` | `10000` | Daemon poll interval (ms) |
| `--stall-threshold-ms <ms>` | `OREVEIL_WATCHTOWER_STALL_THRESHOLD_MS` | `120000` | Tip-stall threshold before `DEGRADED` |
| `--degraded-threshold <n>` | `OREVEIL_WATCHTOWER_DEGRADED_THRESHOLD` | `3` | Consecutive RPC failures before `DEGRADED` |
| `--health-interval-ms <ms>` | `OREVEIL_WATCHTOWER_HEALTH_INTERVAL_MS` | `60000` | Periodic `[Watchtower:HEALTH]` log interval |

Endpoint and protocol environment variables read by `buildWatchtowerCliConfig()`:

- `DIANA_RPC_URL` (default `https://evm-testnet.qore.host`)
- `DIANA_COMET_RPC` (default `https://rpc-testnet.qore.host`) and optional `DIANA_COSMOS_REST` (switches from `HttpCometBftClient` to `CosmosRestCometBftClient`)
- `OREVEIL_SETTLER_V2_ADDRESS` (defaults to `deployments/diana-v2.json` `contractAddress`)
- `OREVEIL_START_BLOCK` (defaults to `deployments/diana-v2.json` `blockNumber`)
- `OREVEIL_FEE_VAULT`, `OREVEIL_COMET_CHECKPOINT_PATH`, `OREVEIL_WATCHTOWER_RPC_RETRIES`, `OREVEIL_WATCHTOWER_RPC_RETRY_DELAY_MS`

All numeric flags/env vars and `--db` fail closed on empty or invalid values.

---

## 4. Safe Startup, Shutdown, Backup & Recovery

- **Start (Diana, read-only monitoring — auto-challenge disabled):**
  ```powershell
  Remove-Item Env:OREVEIL_AUTO_CHALLENGE,Env:OREVEIL_CHALLENGER_PRIVATE_KEY -ErrorAction SilentlyContinue
  $env:DIANA_RPC_URL = "https://evm-testnet.qore.host"
  $env:DIANA_COMET_RPC = "https://rpc-testnet.qore.host"
  $env:OREVEIL_SETTLER_V2_ADDRESS = "0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0"
  $env:OREVEIL_FEE_VAULT = "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561"
  $env:OREVEIL_WATCHTOWER_MAX_RPC_RPS = "10"
  npm run watchtower:daemon -- --chunk-size 250 --poll-interval 5000
  ```
- **Graceful Shutdown:** Send `SIGINT` (`Ctrl+C`) or `SIGTERM`. The daemon aborts its sleep timer and in-flight RPCs via `AbortController`, allows any active `runWtTx()` to commit or roll back, closes SQLite via `watchtower.close()`, and deletes `<dbPath>.lock` only if owned by the exiting worker.
- **Restart Recovery:** On restart, `hydrateFromWatchtowerDb()` reloads `synced_block`, `forward_synced_through`, balances, and nonces from SQLite. `getNextForwardScanBlock()` resumes at `synced_block` if never forward-committed, or `synced_block + 1` if already committed. Stale `<dbPath>.lock` files from dead PIDs are automatically recovered; live-PID locks fail closed (`WATCHTOWER_LOCK_HELD`).
- **RPC Outage Recovery:** Transient `429`/`502`/`503`/`504`/timeout errors are retried with bounded exponential backoff + jitter. During prolonged outages, the daemon remains alive in `DEGRADED` state without losing committed progress and automatically returns to `CATCHING_UP` / `SYNCED` when RPC connectivity recovers.
- **Checkpoint Expiry:** `verifyPersistedTrustedCheckpoint()` fails closed if `nowMs > trustedTimeMs + trustingPeriodMs`. During catch-up, once forward sync advances past `trusted_height`, `syncSingleChunk()` automatically advances `wt_trusted_checkpoint`.
- **Safe Database Backup:** Stop Watchtower cleanly, then create a consistent SQLite backup (e.g. via SQLite `.backup` or Node `DatabaseSync` backup/copy after confirming zero `-wal` bytes) and record its SHA-256 hash.

---

## 5. Operations Requiring Explicit Human Authorization

1. Executing remaining production backward anchoring on `deployments/watchtower-v2.db`.
2. Executing production forward catch-up on `deployments/watchtower-v2.db`.
3. Starting a persistent Watchtower daemon or Diana Testnet soak test.
4. Enabling automatic fraud challenges (`OREVEIL_AUTO_CHALLENGE=true` + dedicated `OREVEIL_CHALLENGER_PRIVATE_KEY`), opening EVM windows, or broadcasting any on-chain transaction.
