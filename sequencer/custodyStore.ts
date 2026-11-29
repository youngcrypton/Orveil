import { DatabaseSync } from "node:sqlite";
import { ethers } from "ethers";
import * as fs from "fs";
import * as path from "path";

export type ContractVersionMode = "V2_ACTIVE" | "V1_READONLY";

export type CustodySyncStatus =
  | "HEALTHY"
  | "FINALITY_UNVERIFIED_DEGRADED"
  | "DEPOSIT_REORG_HALTED"
  | "SOLVENCY_BREACH_HALTED"
  | "DA_STATE_MISMATCH_HALTED";

export type AccountKind = "TRADER" | "PROTOCOL_FEE_VAULT";

export type BatchLifecycleState =
  | "PREPARED"
  | "BROADCAST"
  | "MINED"
  | "FINALIZED"
  | "FAILED_REVERTED";

export interface DeploymentScope {
  chainId: number;
  settlerAddress: string;
}

export interface InitializeScopeParams extends DeploymentScope {
  contractVersion: ContractVersionMode;
  deploymentBlock: number;
  deploymentBlockHash: string;
  approvedFeeVault?: string;
}

export interface SyncCursorRecord {
  chainId: number;
  settlerAddress: string;
  contractVersion: ContractVersionMode;
  deploymentBlock: number;
  lastFinalizedBlock: number;
  lastFinalizedHash: string;
  lastBatchId: number;
  lastBatchCutoffBlock: number;
  lastBatchCutoffHash: string;
  latestStateRoot: string;
  status: CustodySyncStatus;
  haltReason: string | null;
  updatedAt: string;
}

export interface FinalizedBlockRecord {
  chainId: number;
  settlerAddress: string;
  blockNumber: number;
  blockHash: string;
  parentHash: string;
  blockTimestamp: number;
  cometHeight: number | null;
  cometBlockHash: string | null;
  cometAppHash: string | null;
  verifiedVotingPower: string | null;
  totalVotingPower: string | null;
  verifiedAt: string;
}

export interface DepositRecordInput {
  chainId: number;
  settlerAddress: string;
  txHash: string;
  logIndex: number;
  blockNumber: number;
  blockHash: string;
  userAddress: string;
  assetAddress: string;
  amountWei: string | bigint;
}

export interface StoredDepositRecord {
  chainId: number;
  settlerAddress: string;
  txHash: string;
  logIndex: number;
  blockNumber: number;
  blockHash: string;
  userAddress: string;
  assetAddress: string;
  amountWei: string;
  appliedBatchId: number | null;
  ingestedAt: string;
}

export interface CommitDepositsResult {
  insertedCount: number;
  deduplicatedCount: number;
  lastFinalizedBlock: number;
  lastFinalizedHash: string;
}

export interface PrepareBatchSubmissionInput {
  chainId: number;
  settlerAddress: string;
  batchId: number;
  epochId: number;
  prevBatchCutoffBlock: number;
  depositCutoffBlock: number;
  depositCutoffHash: string;
  feeVault: string;
  prevStateRoot: string;
  newStateRoot: string;
  withdrawalRoot: string;
  dataHash: string;
  daPayloadHex: string;
  commitmentHash: string;
  signatureHex: string;
  sequencerSender: string;
  txNonce: number;
  signedRawTx: string;
  txHash?: string;
}

export interface BatchSubmissionRecord {
  chainId: number;
  settlerAddress: string;
  batchId: number;
  epochId: number;
  prevBatchCutoffBlock: number;
  depositCutoffBlock: number;
  depositCutoffHash: string;
  feeVault: string;
  prevStateRoot: string;
  newStateRoot: string;
  withdrawalRoot: string;
  dataHash: string;
  daPayloadHex: string;
  commitmentHash: string;
  signatureHex: string;
  lifecycleState: BatchLifecycleState;
  sequencerSender: string;
  txNonce: number;
  signedRawTx: string;
  txHash: string;
  minedBlockNumber: number | null;
  minedBlockHash: string | null;
  finalizedBlockNumber: number | null;
  finalizedBlockHash: string | null;
  failureReason: string | null;
  stateRootFormatVersion: number;
  quarantined: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface StoredLedgerBalance {
  chainId: number;
  settlerAddress: string;
  accountKind: AccountKind;
  accountAddress: string;
  assetAddress: string;
  balanceWei: string;
  updatedAt: string;
}

export interface HaltEventRecord {
  id: number;
  chainId: number;
  settlerAddress: string;
  status: CustodySyncStatus;
  reason: string;
  expectedHash: string | null;
  observedHash: string | null;
  atBlockNumber: number | null;
  createdAt: string;
}

export interface TrustedCometValidatorSnapshot {
  address: string;
  pub_key: {
    type: string;
    value: string;
  };
  voting_power: string;
}

export interface TrustedCheckpointRecord {
  chainId: number;
  settlerAddress: string;
  cosmosChainId: string;
  trustedHeight: number;
  trustedTimeIso: string;
  trustedTimeMs: number;
  trustedBlockHash: string;
  trustedAppHash: string;
  trustedValidatorsHash: string;
  trustedNextValidatorsHash: string;
  trustedSignedHeaderJson: string;
  trustedValidators: TrustedCometValidatorSnapshot[];
  trustingPeriodMs: number;
  trustLevelNumerator: number;
  trustLevelDenominator: number;
  updatedAt: string;
}

export interface HistoricalAuditStateRecord {
  chainId: number;
  settlerAddress: string;
  currentSweepId: number;
  lastDepositBlock: number;
  lastDepositTxHash: string;
  lastDepositLogIndex: number;
  completedSweeps: number;
  lastAuditAt: string;
}

export interface WithdrawalExecutionProof {
  batchId: number;
  withdrawalIndex: number;
  executedTxHash: string;
  executedBlock: number;
  executedBlockHash: string;
  logIndex: number;
  receiptStatus: number;
  logAddress: string;
  logTopics: readonly string[];
  logData: string;
}

export interface SolvencyCheckResult {
  chainId: number;
  settlerAddress: string;
  assetAddress: string;
  tokenDecimals: number;
  vaultBalanceWei: bigint;
  traderLiabilities: bigint;
  feeLiabilities: bigint;
  pendingWithdrawals: bigint;
  sequencerBondWei: bigint;
  totalLiabilities: bigint;
  surplus: bigint;
  passed: boolean;
  atBatchId: number;
  atBlockNumber: number;
  atBlockHash: string;
}

export interface AuthoritativeVaultBalance {
  chainId: number;
  settlerAddress: string;
  assetAddress: string;
  tokenDecimals: number;
  vaultBalanceWei: bigint;
  atBlockNumber: number;
  atBlockHash: string;
}

export interface ApplyBatchAccountingResult {
  batchId: number;
  creditedDepositsCount: number;
  fillsApplied: number;
  noncesConsumed: number;
  withdrawalsApplied: number;
  computedStateRoot: string;
}

export interface HistoricalAuditPendingCounts {
  currentSweepId: number;
  completedSweeps: number;
  outstandingDeposits: number;
  outstandingCutoffs: number;
  totalOutstanding: number;
  totalDeposits: number;
  totalCutoffs: number;
  isComplete: boolean;
}

export interface BatchCutoffAuditRecord {
  batchId: number;
  prevBatchCutoffBlock: number;
  depositCutoffBlock: number;
  depositCutoffHash: string;
  lifecycleState: BatchLifecycleState;
  lastAuditedSweep: number;
}

export class DepositConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DepositConflictError";
  }
}

export class CustodyInvariantError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CustodyInvariantError";
  }
}

const DECIMAL_UINT_REGEX = /^(0|[1-9][0-9]*)$/;
const HEX32_REGEX = /^0x[0-9a-f]{64}$/;
const HEX_BYTES_REGEX = /^0x([0-9a-f]{2})+$/;

export function normalizeChainId(chainId: number): number {
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    throw new CustodyInvariantError(`Invalid chainId: ${chainId}`);
  }
  return chainId;
}

export function normalizeSettlerAddress(addr: string): string {
  if (!addr || !ethers.isAddress(addr)) {
    throw new CustodyInvariantError(`Invalid settlerAddress: "${addr}"`);
  }
  const normalized = ethers.getAddress(addr);
  if (normalized === ethers.ZeroAddress) {
    throw new CustodyInvariantError("settlerAddress cannot be the zero address");
  }
  return normalized;
}

export function normalizeAccountOrAssetAddress(addr: string, label: string): string {
  if (!addr || !ethers.isAddress(addr)) {
    throw new CustodyInvariantError(`Invalid ${label}: "${addr}"`);
  }
  return ethers.getAddress(addr);
}

export function normalizeHex32(hex: string, label: string): string {
  if (typeof hex !== "string") {
    throw new CustodyInvariantError(`Invalid ${label}: expected hex string`);
  }
  const lower = hex.toLowerCase();
  if (!HEX32_REGEX.test(lower)) {
    throw new CustodyInvariantError(`Invalid ${label}: expected 32-byte 0x hex string, got "${hex}"`);
  }
  return lower;
}

export function normalizeHexBytes(hex: string, label: string): string {
  if (typeof hex !== "string") {
    throw new CustodyInvariantError(`Invalid ${label}: expected hex string`);
  }
  const lower = hex.toLowerCase();
  if (!HEX_BYTES_REGEX.test(lower)) {
    throw new CustodyInvariantError(`Invalid ${label}: expected non-empty even-length 0x hex bytes`);
  }
  return lower;
}

/**
 * Validates and formats an exact EVM monetary value as a base-10 integer string.
 * Rejects floating-point numbers, scientific notation, negatives, and malformed strings.
 */
export function normalizeDecimalAmount(
  value: string | bigint,
  label: string,
  allowZero = true
): string {
  let str: string;
  if (typeof value === "bigint") {
    if (value < 0n) {
      throw new CustodyInvariantError(`${label}: negative bigint ${value} is forbidden`);
    }
    str = value.toString(10);
  } else if (typeof value === "string") {
    if (!DECIMAL_UINT_REGEX.test(value)) {
      throw new CustodyInvariantError(
        `${label}: monetary values must be base-10 non-negative integer strings, got "${value}"`
      );
    }
    str = value;
  } else {
    throw new CustodyInvariantError(
      `${label}: numeric/floating-point values are forbidden; pass bigint or decimal string`
    );
  }
  if (!allowZero && str === "0") {
    throw new CustodyInvariantError(`${label}: amount must be strictly positive (> 0)`);
  }
  return str;
}

export function normalizeNonNegativeSafeInt(value: number, label: string): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new CustodyInvariantError(`${label}: expected non-negative safe integer, got ${value}`);
  }
  return value;
}

/**
 * CustodyStore
 *
 * SQLite-backed ACID local projection of L1 deposits, finalized block headers,
 * scoped off-chain ledger state, consumed nonces, and batch submission lifecycle.
 *
 * Stage 6.2A boundaries:
 * - Deposits ingested here MUST remain unassigned (applied_batch_id = NULL) and
 *   MUST NOT mutate ledger_balances until DA V2 cutoff binding in Stage 6.2B.
 * - Monetary fields are strictly stored and returned as decimal integer strings.
 */
export class CustodyStore {
  public readonly dbPath: string;
  private readonly db: DatabaseSync;

  constructor(dbPath: string) {
    this.dbPath = dbPath;
    if (dbPath !== ":memory:") {
      const dir = path.dirname(path.resolve(dbPath));
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
    }
    this.db = new DatabaseSync(dbPath);
    this.configurePragmas();
    this.initSchema();
  }

  private configurePragmas(): void {
    this.db.exec("PRAGMA busy_timeout = 5000;");
    this.db.exec("PRAGMA foreign_keys = ON;");
    if (this.dbPath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
      this.db.exec("PRAGMA synchronous = FULL;");
    }
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS protocol_config (
        chain_id           INTEGER NOT NULL,
        settler_address    TEXT NOT NULL,
        approved_fee_vault TEXT,
        contract_version   TEXT NOT NULL CHECK (contract_version IN ('V2_ACTIVE', 'V1_READONLY')),
        deployment_block   INTEGER NOT NULL CHECK (deployment_block >= 0),
        updated_at         TEXT NOT NULL,
        PRIMARY KEY (chain_id, settler_address)
      );

      CREATE TABLE IF NOT EXISTS sync_cursor (
        chain_id                 INTEGER NOT NULL,
        settler_address          TEXT NOT NULL,
        contract_version         TEXT NOT NULL CHECK (contract_version IN ('V2_ACTIVE', 'V1_READONLY')),
        deployment_block         INTEGER NOT NULL CHECK (deployment_block >= 0),
        last_finalized_block     INTEGER NOT NULL CHECK (last_finalized_block >= 0),
        last_finalized_hash      TEXT NOT NULL,
        last_batch_id            INTEGER NOT NULL CHECK (last_batch_id >= 0),
        last_batch_cutoff_block  INTEGER NOT NULL CHECK (last_batch_cutoff_block >= 0),
        last_batch_cutoff_hash   TEXT NOT NULL,
        latest_state_root        TEXT NOT NULL,
        status                   TEXT NOT NULL CHECK (status IN (
          'HEALTHY',
          'FINALITY_UNVERIFIED_DEGRADED',
          'DEPOSIT_REORG_HALTED',
          'SOLVENCY_BREACH_HALTED',
          'DA_STATE_MISMATCH_HALTED'
        )),
        halt_reason              TEXT,
        updated_at               TEXT NOT NULL,
        PRIMARY KEY (chain_id, settler_address)
      );

      CREATE TABLE IF NOT EXISTS finalized_blocks (
        chain_id               INTEGER NOT NULL,
        settler_address        TEXT NOT NULL,
        block_number           INTEGER NOT NULL CHECK (block_number >= 0),
        block_hash             TEXT NOT NULL,
        parent_hash            TEXT NOT NULL,
        block_timestamp        INTEGER NOT NULL CHECK (block_timestamp >= 0),
        comet_height           INTEGER,
        comet_block_hash       TEXT,
        comet_app_hash         TEXT,
        verified_voting_power  TEXT,
        total_voting_power     TEXT,
        verified_at            TEXT NOT NULL,
        PRIMARY KEY (chain_id, settler_address, block_number)
      );

      CREATE TABLE IF NOT EXISTS ingested_deposits (
        chain_id           INTEGER NOT NULL,
        settler_address    TEXT NOT NULL,
        tx_hash            TEXT NOT NULL,
        log_index          INTEGER NOT NULL CHECK (log_index >= 0),
        block_number       INTEGER NOT NULL CHECK (block_number >= 0),
        block_hash         TEXT NOT NULL,
        user_address       TEXT NOT NULL,
        asset_address      TEXT NOT NULL,
        amount_wei         TEXT NOT NULL,
        applied_batch_id   INTEGER,
        last_audited_sweep INTEGER NOT NULL DEFAULT 0 CHECK (last_audited_sweep >= 0),
        ingested_at        TEXT NOT NULL,
        PRIMARY KEY (chain_id, settler_address, tx_hash, log_index),
        FOREIGN KEY (chain_id, settler_address, block_number)
          REFERENCES finalized_blocks (chain_id, settler_address, block_number)
      );

      CREATE INDEX IF NOT EXISTS idx_deposits_scope_block
        ON ingested_deposits (chain_id, settler_address, block_number, log_index);

      CREATE INDEX IF NOT EXISTS idx_deposits_unassigned
        ON ingested_deposits (chain_id, settler_address, applied_batch_id, block_number, log_index);

      CREATE TABLE IF NOT EXISTS ledger_balances (
        chain_id         INTEGER NOT NULL,
        settler_address  TEXT NOT NULL,
        account_kind     TEXT NOT NULL CHECK (account_kind IN ('TRADER', 'PROTOCOL_FEE_VAULT')),
        account_address  TEXT NOT NULL,
        asset_address    TEXT NOT NULL,
        balance_wei      TEXT NOT NULL,
        updated_at       TEXT NOT NULL,
        PRIMARY KEY (chain_id, settler_address, account_kind, account_address, asset_address)
      );

      CREATE TABLE IF NOT EXISTS consumed_nonces (
        chain_id         INTEGER NOT NULL,
        settler_address  TEXT NOT NULL,
        trader_address   TEXT NOT NULL,
        order_nonce      TEXT NOT NULL,
        batch_id         INTEGER NOT NULL CHECK (batch_id >= 0),
        consumed_at      TEXT NOT NULL,
        PRIMARY KEY (chain_id, settler_address, trader_address, order_nonce)
      );

      CREATE TABLE IF NOT EXISTS batch_submissions (
        chain_id                 INTEGER NOT NULL,
        settler_address          TEXT NOT NULL,
        batch_id                 INTEGER NOT NULL CHECK (batch_id > 0),
        epoch_id                 INTEGER NOT NULL CHECK (epoch_id >= 0),
        prev_batch_cutoff_block  INTEGER NOT NULL CHECK (prev_batch_cutoff_block >= 0),
        deposit_cutoff_block     INTEGER NOT NULL CHECK (deposit_cutoff_block >= 0),
        deposit_cutoff_hash      TEXT NOT NULL,
        fee_vault                TEXT NOT NULL,
        prev_state_root          TEXT NOT NULL,
        new_state_root           TEXT NOT NULL,
        withdrawal_root          TEXT NOT NULL,
        data_hash                TEXT NOT NULL,
        da_payload_hex           TEXT NOT NULL,
        commitment_hash          TEXT NOT NULL,
        signature_hex            TEXT NOT NULL,
        lifecycle_state          TEXT NOT NULL CHECK (lifecycle_state IN (
          'PREPARED',
          'BROADCAST',
          'MINED',
          'FINALIZED',
          'FAILED_REVERTED'
        )),
        sequencer_sender         TEXT NOT NULL,
        tx_nonce                 INTEGER NOT NULL CHECK (tx_nonce >= 0),
        signed_raw_tx            TEXT NOT NULL,
        tx_hash                  TEXT NOT NULL,
        mined_block_number       INTEGER,
        mined_block_hash         TEXT,
        finalized_block_number   INTEGER,
        finalized_block_hash     TEXT,
        failure_reason           TEXT,
        last_audited_sweep       INTEGER NOT NULL DEFAULT 0 CHECK (last_audited_sweep >= 0),
        accounting_applied       INTEGER NOT NULL DEFAULT 0 CHECK (accounting_applied IN (0, 1)),
        state_root_format_version INTEGER NOT NULL DEFAULT 2 CHECK (state_root_format_version IN (1, 2)),
        quarantined              INTEGER NOT NULL DEFAULT 0 CHECK (quarantined IN (0, 1)),
        created_at               TEXT NOT NULL,
        updated_at               TEXT NOT NULL,
        PRIMARY KEY (chain_id, settler_address, batch_id)
      );

      CREATE INDEX IF NOT EXISTS idx_batch_submissions_lifecycle
        ON batch_submissions (chain_id, settler_address, lifecycle_state, batch_id);

      CREATE TABLE IF NOT EXISTS withdrawal_leaves (
        chain_id          INTEGER NOT NULL,
        settler_address   TEXT NOT NULL,
        batch_id          INTEGER NOT NULL CHECK (batch_id > 0),
        withdrawal_index  INTEGER NOT NULL CHECK (withdrawal_index >= 0),
        leaf_hash         TEXT NOT NULL,
        recipient         TEXT NOT NULL,
        asset_address     TEXT NOT NULL,
        amount_wei        TEXT NOT NULL,
        status            TEXT NOT NULL CHECK (status IN ('UNCLAIMED', 'EXECUTED')),
        executed_tx_hash  TEXT,
        executed_block    INTEGER,
        PRIMARY KEY (chain_id, settler_address, batch_id, withdrawal_index)
      );

      CREATE TABLE IF NOT EXISTS reconciliation_snapshots (
        id                     INTEGER PRIMARY KEY AUTOINCREMENT,
        chain_id               INTEGER NOT NULL,
        settler_address        TEXT NOT NULL,
        at_block_number        INTEGER NOT NULL CHECK (at_block_number >= 0),
        at_batch_id            INTEGER NOT NULL CHECK (at_batch_id >= 0),
        asset_address          TEXT NOT NULL,
        vault_balance_v        TEXT NOT NULL,
        user_liabilities_u     TEXT NOT NULL,
        fee_vault_f            TEXT NOT NULL,
        pending_withdrawals_w  TEXT NOT NULL,
        sequencer_bond_b       TEXT NOT NULL,
        l1_reported_liability  TEXT,
        passed                 INTEGER NOT NULL CHECK (passed IN (0, 1)),
        details                TEXT,
        created_at             TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS halt_events (
        id               INTEGER PRIMARY KEY AUTOINCREMENT,
        chain_id         INTEGER NOT NULL,
        settler_address  TEXT NOT NULL,
        status           TEXT NOT NULL,
        reason           TEXT NOT NULL,
        expected_hash    TEXT,
        observed_hash    TEXT,
        at_block_number  INTEGER,
        created_at       TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS trusted_checkpoints (
        chain_id                     INTEGER NOT NULL,
        settler_address              TEXT NOT NULL,
        cosmos_chain_id              TEXT NOT NULL,
        trusted_height               INTEGER NOT NULL CHECK (trusted_height >= 0),
        trusted_time_iso             TEXT NOT NULL,
        trusted_time_ms              INTEGER NOT NULL CHECK (trusted_time_ms >= 0),
        trusted_block_hash           TEXT NOT NULL,
        trusted_app_hash             TEXT NOT NULL,
        trusted_validators_hash      TEXT NOT NULL,
        trusted_next_validators_hash TEXT NOT NULL,
        trusted_signed_header_json   TEXT NOT NULL,
        trusted_validators_json      TEXT NOT NULL,
        trusting_period_ms           INTEGER NOT NULL CHECK (trusting_period_ms > 0),
        trust_level_numerator        INTEGER NOT NULL CHECK (trust_level_numerator >= 1),
        trust_level_denominator      INTEGER NOT NULL CHECK (trust_level_denominator > trust_level_numerator),
        updated_at                   TEXT NOT NULL,
        PRIMARY KEY (chain_id, settler_address)
      );

      CREATE TABLE IF NOT EXISTS historical_audit_state (
        chain_id               INTEGER NOT NULL,
        settler_address        TEXT NOT NULL,
        current_sweep_id       INTEGER NOT NULL DEFAULT 1 CHECK (current_sweep_id >= 1),
        last_deposit_block     INTEGER NOT NULL CHECK (last_deposit_block >= 0),
        last_deposit_tx_hash   TEXT NOT NULL,
        last_deposit_log_index INTEGER NOT NULL CHECK (last_deposit_log_index >= -1),
        completed_sweeps       INTEGER NOT NULL CHECK (completed_sweeps >= 0),
        last_audit_at          TEXT NOT NULL,
        PRIMARY KEY (chain_id, settler_address)
      );
    `);

    this.migrateLegacyAuditSchema();
  }

  private hasTableColumn(tableName: string, columnName: string): boolean {
    const rows = this.db.prepare(`PRAGMA table_info(${tableName});`).all();
    return rows.some((r) => String(r.name) === columnName);
  }

  /**
   * Idempotent schema migration for pre-existing Stage 6.2A SQLite files:
   * adds per-record audit generation columns and current_sweep_id without resetting
   * or skipping existing historical rows.
   */
  private migrateLegacyAuditSchema(): void {
    this.runInTransaction(() => {
      if (!this.hasTableColumn("ingested_deposits", "last_audited_sweep")) {
        this.db.exec(
          "ALTER TABLE ingested_deposits ADD COLUMN last_audited_sweep INTEGER NOT NULL DEFAULT 0;"
        );
      }
      if (!this.hasTableColumn("batch_submissions", "last_audited_sweep")) {
        this.db.exec(
          "ALTER TABLE batch_submissions ADD COLUMN last_audited_sweep INTEGER NOT NULL DEFAULT 0;"
        );
      }
      if (!this.hasTableColumn("batch_submissions", "accounting_applied")) {
        this.db.exec(
          "ALTER TABLE batch_submissions ADD COLUMN accounting_applied INTEGER NOT NULL DEFAULT 0;"
        );
      }
      if (!this.hasTableColumn("batch_submissions", "state_root_format_version")) {
        this.db.exec(
          "ALTER TABLE batch_submissions ADD COLUMN state_root_format_version INTEGER NOT NULL DEFAULT 1;"
        );
      }
      if (!this.hasTableColumn("batch_submissions", "quarantined")) {
        this.db.exec(
          "ALTER TABLE batch_submissions ADD COLUMN quarantined INTEGER NOT NULL DEFAULT 0;"
        );
      }
      // Quarantine any pre-upgrade V2 pending/in-flight batch records prepared under the legacy root format
      this.db.exec(`
        UPDATE batch_submissions
        SET lifecycle_state = 'FAILED_REVERTED',
            quarantined = 1,
            failure_reason = 'QUARANTINED_LEGACY_STATE_ROOT_FORMAT: prepared under pre-OREVEIL_STATE_ROOT_V2 encoding'
        WHERE lifecycle_state IN ('PREPARED', 'BROADCAST')
          AND state_root_format_version < 2
          AND EXISTS (
            SELECT 1 FROM protocol_config pc
            WHERE pc.chain_id = batch_submissions.chain_id
              AND pc.settler_address = batch_submissions.settler_address
              AND pc.contract_version = 'V2_ACTIVE'
          );
      `);
      if (!this.hasTableColumn("historical_audit_state", "current_sweep_id")) {
        this.db.exec(
          "ALTER TABLE historical_audit_state ADD COLUMN current_sweep_id INTEGER NOT NULL DEFAULT 1;"
        );
        // Any legacy DB with completed_sweeps > 0 gets bumped to completed_sweeps + 1 so
        // pre-migration rows (default last_audited_sweep = 0) enter an explicit new audit sweep.
        this.db.exec(
          "UPDATE historical_audit_state SET current_sweep_id = completed_sweeps + 1 WHERE completed_sweeps > 0 AND current_sweep_id <= completed_sweeps;"
        );
      }
      this.db.exec(
        "CREATE INDEX IF NOT EXISTS idx_deposits_audit_sweep ON ingested_deposits (chain_id, settler_address, last_audited_sweep, block_number, log_index, tx_hash);"
      );
      this.db.exec(
        "CREATE INDEX IF NOT EXISTS idx_batch_audit_sweep ON batch_submissions (chain_id, settler_address, last_audited_sweep, batch_id);"
      );
    });
  }

  public close(): void {
    if (this.db.isOpen) {
      this.db.close();
    }
  }

  public runInTransaction<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const result = fn();
      this.db.exec("COMMIT;");
      return result;
    } catch (err) {
      if (this.db.isTransaction) {
        this.db.exec("ROLLBACK;");
      }
      throw err;
    }
  }

  /**
   * Initializes deployment scope idempotently. Rejects mismatched configuration
   * if the same (chainId, settlerAddress) was already initialized differently.
   */
  public initializeScope(params: InitializeScopeParams): SyncCursorRecord {
    const chainId = normalizeChainId(params.chainId);
    const settlerAddress = normalizeSettlerAddress(params.settlerAddress);
    const deploymentBlock = normalizeNonNegativeSafeInt(params.deploymentBlock, "deploymentBlock");
    const deploymentBlockHash = normalizeHex32(params.deploymentBlockHash, "deploymentBlockHash");
    const approvedFeeVault = params.approvedFeeVault
      ? normalizeAccountOrAssetAddress(params.approvedFeeVault, "approvedFeeVault")
      : null;

    if (approvedFeeVault === ethers.ZeroAddress) {
      throw new CustodyInvariantError("approvedFeeVault cannot be the zero address");
    }

    return this.runInTransaction(() => {
      const existing = this.getSyncCursor(chainId, settlerAddress);
      if (existing) {
        if (
          existing.contractVersion !== params.contractVersion ||
          existing.deploymentBlock !== deploymentBlock
        ) {
          throw new CustodyInvariantError(
            `Scope (${chainId}, ${settlerAddress}) already initialized with version=${existing.contractVersion}, ` +
            `deploymentBlock=${existing.deploymentBlock}; refusing overwrite with version=${params.contractVersion}, ` +
            `deploymentBlock=${deploymentBlock}`
          );
        }
        const existingCfg = this.getProtocolConfig(chainId, settlerAddress);
        if (
          approvedFeeVault &&
          existingCfg?.approvedFeeVault &&
          existingCfg.approvedFeeVault !== approvedFeeVault
        ) {
          throw new CustodyInvariantError(
            `approvedFeeVault mismatch for (${chainId}, ${settlerAddress}): ` +
            `stored=${existingCfg.approvedFeeVault}, requested=${approvedFeeVault}`
          );
        }
        if (approvedFeeVault && !existingCfg?.approvedFeeVault) {
          this.setApprovedFeeVaultInternal(chainId, settlerAddress, approvedFeeVault);
        }
        return existing;
      }

      const now = new Date().toISOString();
      if (approvedFeeVault) {
        this.assertAddressNotUsedAsTraderInternal(chainId, settlerAddress, approvedFeeVault);
      }

      this.db
        .prepare(
          `INSERT INTO protocol_config (
             chain_id, settler_address, approved_fee_vault, contract_version, deployment_block, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?)`
        )
        .run(
          chainId,
          settlerAddress,
          approvedFeeVault,
          params.contractVersion,
          deploymentBlock,
          now
        );

      const initialCutoffBlock = deploymentBlock > 0 ? deploymentBlock - 1 : 0;
      const initialCursorHash = deploymentBlock > 0 ? ethers.ZeroHash : deploymentBlockHash;

      this.db
        .prepare(
          `INSERT INTO sync_cursor (
             chain_id, settler_address, contract_version, deployment_block,
             last_finalized_block, last_finalized_hash,
             last_batch_id, last_batch_cutoff_block, last_batch_cutoff_hash,
             latest_state_root, status, halt_reason, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, 'HEALTHY', NULL, ?)`
        )
        .run(
          chainId,
          settlerAddress,
          params.contractVersion,
          deploymentBlock,
          initialCutoffBlock,
          initialCursorHash,
          initialCutoffBlock,
          initialCursorHash,
          ethers.ZeroHash,
          now
        );

      const created = this.getSyncCursor(chainId, settlerAddress);
      if (!created) {
        throw new CustodyInvariantError("Failed to persist initial sync_cursor row");
      }
      this.ensureHistoricalAuditStateInternal(chainId, settlerAddress, now);
      return created;
    });
  }

  public getProtocolConfig(
    chainId: number,
    settlerAddress: string
  ): {
    chainId: number;
    settlerAddress: string;
    approvedFeeVault: string | null;
    contractVersion: ContractVersionMode;
    deploymentBlock: number;
    updatedAt: string;
  } | null {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const row = this.db
      .prepare(
        `SELECT chain_id, settler_address, approved_fee_vault, contract_version, deployment_block, updated_at
         FROM protocol_config WHERE chain_id = ? AND settler_address = ?`
      )
      .get(cid, settler);
    if (!row) return null;
    return {
      chainId: Number(row.chain_id),
      settlerAddress: String(row.settler_address),
      approvedFeeVault: row.approved_fee_vault ? String(row.approved_fee_vault) : null,
      contractVersion: String(row.contract_version) as ContractVersionMode,
      deploymentBlock: Number(row.deployment_block),
      updatedAt: String(row.updated_at)
    };
  }

  public setApprovedFeeVault(
    chainId: number,
    settlerAddress: string,
    approvedFeeVault: string
  ): void {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const vault = normalizeAccountOrAssetAddress(approvedFeeVault, "approvedFeeVault");
    if (vault === ethers.ZeroAddress) {
      throw new CustodyInvariantError("approvedFeeVault cannot be the zero address");
    }
    this.runInTransaction(() => {
      this.setApprovedFeeVaultInternal(cid, settler, vault);
    });
  }

  private setApprovedFeeVaultInternal(
    chainId: number,
    settlerAddress: string,
    vault: string
  ): void {
    this.assertAddressNotUsedAsTraderInternal(chainId, settlerAddress, vault);
    const res = this.db
      .prepare(
        `UPDATE protocol_config
         SET approved_fee_vault = ?, updated_at = ?
         WHERE chain_id = ? AND settler_address = ?`
      )
      .run(vault, new Date().toISOString(), chainId, settlerAddress);
    if (Number(res.changes) === 0) {
      throw new CustodyInvariantError(
        `Scope (${chainId}, ${settlerAddress}) is not initialized in protocol_config`
      );
    }
  }

  private assertAddressNotUsedAsTraderInternal(
    chainId: number,
    settlerAddress: string,
    vaultAddress: string
  ): void {
    const collision = this.db
      .prepare(
        `SELECT 1 FROM ledger_balances
         WHERE chain_id = ? AND settler_address = ? AND account_kind = 'TRADER' AND account_address = ?
         LIMIT 1`
      )
      .get(chainId, settlerAddress, vaultAddress);
    if (collision) {
      throw new CustodyInvariantError(
        `Address collision: ${vaultAddress} already exists as a TRADER account in (${chainId}, ${settlerAddress})`
      );
    }
  }

  public getSyncCursor(chainId: number, settlerAddress: string): SyncCursorRecord | null {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const row = this.db
      .prepare(
        `SELECT chain_id, settler_address, contract_version, deployment_block,
                last_finalized_block, last_finalized_hash,
                last_batch_id, last_batch_cutoff_block, last_batch_cutoff_hash,
                latest_state_root, status, halt_reason, updated_at
         FROM sync_cursor WHERE chain_id = ? AND settler_address = ?`
      )
      .get(cid, settler);
    if (!row) return null;
    return {
      chainId: Number(row.chain_id),
      settlerAddress: String(row.settler_address),
      contractVersion: String(row.contract_version) as ContractVersionMode,
      deploymentBlock: Number(row.deployment_block),
      lastFinalizedBlock: Number(row.last_finalized_block),
      lastFinalizedHash: String(row.last_finalized_hash),
      lastBatchId: Number(row.last_batch_id),
      lastBatchCutoffBlock: Number(row.last_batch_cutoff_block),
      lastBatchCutoffHash: String(row.last_batch_cutoff_hash),
      latestStateRoot: String(row.latest_state_root),
      status: String(row.status) as CustodySyncStatus,
      haltReason: row.halt_reason !== null ? String(row.halt_reason) : null,
      updatedAt: String(row.updated_at)
    };
  }

  public getFinalizedBlock(
    chainId: number,
    settlerAddress: string,
    blockNumber: number
  ): FinalizedBlockRecord | null {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const bn = normalizeNonNegativeSafeInt(blockNumber, "blockNumber");
    const row = this.db
      .prepare(
        `SELECT chain_id, settler_address, block_number, block_hash, parent_hash, block_timestamp,
                comet_height, comet_block_hash, comet_app_hash, verified_voting_power, total_voting_power, verified_at
         FROM finalized_blocks WHERE chain_id = ? AND settler_address = ? AND block_number = ?`
      )
      .get(cid, settler, bn);
    if (!row) return null;
    return {
      chainId: Number(row.chain_id),
      settlerAddress: String(row.settler_address),
      blockNumber: Number(row.block_number),
      blockHash: String(row.block_hash),
      parentHash: String(row.parent_hash),
      blockTimestamp: Number(row.block_timestamp),
      cometHeight: row.comet_height !== null ? Number(row.comet_height) : null,
      cometBlockHash: row.comet_block_hash !== null ? String(row.comet_block_hash) : null,
      cometAppHash: row.comet_app_hash !== null ? String(row.comet_app_hash) : null,
      verifiedVotingPower:
        row.verified_voting_power !== null ? String(row.verified_voting_power) : null,
      totalVotingPower: row.total_voting_power !== null ? String(row.total_voting_power) : null,
      verifiedAt: String(row.verified_at)
    };
  }

  public recordHalt(params: {
    chainId: number;
    settlerAddress: string;
    status: Exclude<CustodySyncStatus, "HEALTHY">;
    reason: string;
    expectedHash?: string | null;
    observedHash?: string | null;
    atBlockNumber?: number | null;
  }): void {
    const cid = normalizeChainId(params.chainId);
    const settler = normalizeSettlerAddress(params.settlerAddress);
    const now = new Date().toISOString();

    this.runInTransaction(() => {
      const cursor = this.getSyncCursor(cid, settler);
      if (!cursor) {
        throw new CustodyInvariantError(`Cannot record halt for uninitialized scope (${cid}, ${settler})`);
      }

      this.db
        .prepare(
          `UPDATE sync_cursor
           SET status = ?, halt_reason = ?, updated_at = ?
           WHERE chain_id = ? AND settler_address = ?`
        )
        .run(params.status, params.reason, now, cid, settler);

      this.db
        .prepare(
          `INSERT INTO halt_events (
             chain_id, settler_address, status, reason, expected_hash, observed_hash, at_block_number, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          cid,
          settler,
          params.status,
          params.reason,
          params.expectedHash ?? null,
          params.observedHash ?? null,
          params.atBlockNumber ?? null,
          now
        );
    });
  }

  public getHaltEvents(chainId: number, settlerAddress: string): HaltEventRecord[] {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const rows = this.db
      .prepare(
        `SELECT id, chain_id, settler_address, status, reason, expected_hash, observed_hash, at_block_number, created_at
         FROM halt_events WHERE chain_id = ? AND settler_address = ? ORDER BY id ASC`
      )
      .all(cid, settler);
    return rows.map((r) => ({
      id: Number(r.id),
      chainId: Number(r.chain_id),
      settlerAddress: String(r.settler_address),
      status: String(r.status) as CustodySyncStatus,
      reason: String(r.reason),
      expectedHash: r.expected_hash !== null ? String(r.expected_hash) : null,
      observedHash: r.observed_hash !== null ? String(r.observed_hash) : null,
      atBlockNumber: r.at_block_number !== null ? Number(r.at_block_number) : null,
      createdAt: String(r.created_at)
    }));
  }

  public clearHalt(chainId: number, settlerAddress: string): void {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const res = this.db
      .prepare(
        `UPDATE sync_cursor SET status = 'HEALTHY', halt_reason = NULL, updated_at = ?
         WHERE chain_id = ? AND settler_address = ?`
      )
      .run(new Date().toISOString(), cid, settler);
    if (Number(res.changes) === 0) {
      throw new CustodyInvariantError(`Scope (${cid}, ${settler}) not initialized`);
    }
  }

  /**
   * Atomically persists verified finalized block headers, unassigned deposits
   * (applied_batch_id = NULL), and cursor advancement inside a single SQLite transaction.
   *
   * Never touches ledger_balances in Stage 6.2A.
   */
  public commitFinalizedSyncBatch(params: {
    chainId: number;
    settlerAddress: string;
    blocks: Omit<FinalizedBlockRecord, "chainId" | "settlerAddress" | "verifiedAt">[];
    deposits: DepositRecordInput[];
    targetLastFinalizedBlock: number;
    targetLastFinalizedHash: string;
    nextTrustedCheckpoint?: Omit<TrustedCheckpointRecord, "updatedAt">;
    beforeCursorAdvanceHook?: () => void;
  }): CommitDepositsResult {
    const cid = normalizeChainId(params.chainId);
    const settler = normalizeSettlerAddress(params.settlerAddress);
    const targetBlock = normalizeNonNegativeSafeInt(
      params.targetLastFinalizedBlock,
      "targetLastFinalizedBlock"
    );
    const targetHash = normalizeHex32(params.targetLastFinalizedHash, "targetLastFinalizedHash");

    return this.runInTransaction(() => {
      const cursor = this.getSyncCursor(cid, settler);
      if (!cursor) {
        throw new CustodyInvariantError(`Scope (${cid}, ${settler}) is not initialized`);
      }
      if (cursor.status !== "HEALTHY") {
        throw new CustodyInvariantError(
          `Refusing deposit commit while scope is in ${cursor.status}: ${cursor.haltReason ?? "unknown"}`
        );
      }
      if (targetBlock < cursor.lastFinalizedBlock) {
        throw new DepositConflictError(
          `Finalized cursor regression blocked: current=${cursor.lastFinalizedBlock}, target=${targetBlock}`
        );
      }
      if (targetBlock === cursor.lastFinalizedBlock && targetHash !== cursor.lastFinalizedHash) {
        throw new DepositConflictError(
          `Finalized block hash conflict at #${targetBlock}: stored=${cursor.lastFinalizedHash}, observed=${targetHash}`
        );
      }

      const now = new Date().toISOString();
      const sortedBlocks = [...params.blocks].sort((a, b) => a.blockNumber - b.blockNumber);

      for (const blk of sortedBlocks) {
        const bn = normalizeNonNegativeSafeInt(blk.blockNumber, "blockNumber");
        const bh = normalizeHex32(blk.blockHash, "blockHash");
        const ph = normalizeHex32(blk.parentHash, "parentHash");
        const ts = normalizeNonNegativeSafeInt(blk.blockTimestamp, "blockTimestamp");

        const existingBlk = this.getFinalizedBlock(cid, settler, bn);
        if (existingBlk) {
          if (existingBlk.blockHash !== bh || existingBlk.parentHash !== ph) {
            throw new DepositConflictError(
              `Historical finalized block mismatch at #${bn}: stored=(${existingBlk.blockHash}, parent=${existingBlk.parentHash}), ` +
              `observed=(${bh}, parent=${ph})`
            );
          }
          continue;
        }

        const prevBlk = bn > 0 ? this.getFinalizedBlock(cid, settler, bn - 1) : null;
        if (prevBlk && prevBlk.blockHash !== ph) {
          throw new DepositConflictError(
            `Parent hash discontinuity at #${bn}: block(${bn}).parentHash=${ph} != block(${bn - 1}).hash=${prevBlk.blockHash}`
          );
        }

        this.db
          .prepare(
            `INSERT INTO finalized_blocks (
               chain_id, settler_address, block_number, block_hash, parent_hash, block_timestamp,
               comet_height, comet_block_hash, comet_app_hash, verified_voting_power, total_voting_power, verified_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .run(
            cid,
            settler,
            bn,
            bh,
            ph,
            ts,
            blk.cometHeight ?? null,
            blk.cometBlockHash ? normalizeHex32(blk.cometBlockHash, "cometBlockHash") : null,
            blk.cometAppHash ? normalizeHex32(blk.cometAppHash, "cometAppHash") : null,
            blk.verifiedVotingPower !== null
              ? normalizeDecimalAmount(blk.verifiedVotingPower, "verifiedVotingPower")
              : null,
            blk.totalVotingPower !== null
              ? normalizeDecimalAmount(blk.totalVotingPower, "totalVotingPower")
              : null,
            now
          );
      }

      let insertedCount = 0;
      let deduplicatedCount = 0;

      for (const dep of params.deposits) {
        if (normalizeChainId(dep.chainId) !== cid) {
          throw new CustodyInvariantError(
            `Cross-chain deposit rejected: expected ${cid}, got ${dep.chainId}`
          );
        }
        if (normalizeSettlerAddress(dep.settlerAddress) !== settler) {
          throw new CustodyInvariantError(
            `Cross-settler deposit rejected: expected ${settler}, got ${dep.settlerAddress}`
          );
        }
        const txHash = normalizeHex32(dep.txHash, "txHash");
        const logIndex = normalizeNonNegativeSafeInt(dep.logIndex, "logIndex");
        const blockNumber = normalizeNonNegativeSafeInt(dep.blockNumber, "blockNumber");
        const blockHash = normalizeHex32(dep.blockHash, "blockHash");
        const userAddress = normalizeAccountOrAssetAddress(dep.userAddress, "userAddress");
        const assetAddress = normalizeAccountOrAssetAddress(dep.assetAddress, "assetAddress");
        const amountWei = normalizeDecimalAmount(dep.amountWei, "amountWei", false);

        if (blockNumber > targetBlock) {
          throw new CustodyInvariantError(
            `Deposit at block #${blockNumber} exceeds target finalized cursor #${targetBlock}`
          );
        }

        const storedBlock = this.getFinalizedBlock(cid, settler, blockNumber);
        if (!storedBlock || storedBlock.blockHash !== blockHash) {
          throw new DepositConflictError(
            `Deposit (${txHash}:${logIndex}) references unverified or mismatched block #${blockNumber} (${blockHash})`
          );
        }

        const existingDep = this.db
          .prepare(
            `SELECT block_number, block_hash, user_address, asset_address, amount_wei
             FROM ingested_deposits
             WHERE chain_id = ? AND settler_address = ? AND tx_hash = ? AND log_index = ?`
          )
          .get(cid, settler, txHash, logIndex);

        if (existingDep) {
          if (
            Number(existingDep.block_number) !== blockNumber ||
            String(existingDep.block_hash) !== blockHash ||
            String(existingDep.user_address) !== userAddress ||
            String(existingDep.asset_address) !== assetAddress ||
            String(existingDep.amount_wei) !== amountWei
          ) {
            throw new DepositConflictError(
              `Deposit conflict for (${txHash}, logIndex=${logIndex}): existing canonical attributes do not match re-delivered log`
            );
          }
          deduplicatedCount++;
          continue;
        }

        // Stage 6.2A: persist strictly with applied_batch_id = NULL and last_audited_sweep = 0 (unaudited).
        this.db
          .prepare(
            `INSERT INTO ingested_deposits (
               chain_id, settler_address, tx_hash, log_index, block_number, block_hash,
               user_address, asset_address, amount_wei, applied_batch_id, last_audited_sweep, ingested_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?)`
          )
          .run(
            cid,
            settler,
            txHash,
            logIndex,
            blockNumber,
            blockHash,
            userAddress,
            assetAddress,
            amountWei,
            now
          );
        insertedCount++;
      }

      if (params.beforeCursorAdvanceHook) {
        params.beforeCursorAdvanceHook();
      }

      if (params.nextTrustedCheckpoint) {
        this.upsertTrustedCheckpointInternal(params.nextTrustedCheckpoint, now);
      }

      if (targetBlock > cursor.lastFinalizedBlock) {
        const targetBlkRow = this.getFinalizedBlock(cid, settler, targetBlock);
        if (!targetBlkRow || targetBlkRow.blockHash !== targetHash) {
          throw new CustodyInvariantError(
            `Cannot advance sync_cursor to #${targetBlock} (${targetHash}) without matching finalized_blocks entry`
          );
        }
        this.db
          .prepare(
            `UPDATE sync_cursor
             SET last_finalized_block = ?, last_finalized_hash = ?, updated_at = ?
             WHERE chain_id = ? AND settler_address = ?`
          )
          .run(targetBlock, targetHash, now, cid, settler);
      }

      return {
        insertedCount,
        deduplicatedCount,
        lastFinalizedBlock: targetBlock,
        lastFinalizedHash: targetHash
      };
    });
  }

  public getDeposits(
    chainId: number,
    settlerAddress: string,
    opts?: { unassignedOnly?: boolean }
  ): StoredDepositRecord[] {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const whereClause = opts?.unassignedOnly
      ? "WHERE chain_id = ? AND settler_address = ? AND applied_batch_id IS NULL"
      : "WHERE chain_id = ? AND settler_address = ?";
    const rows = this.db
      .prepare(
        `SELECT chain_id, settler_address, tx_hash, log_index, block_number, block_hash,
                user_address, asset_address, amount_wei, applied_batch_id, ingested_at
         FROM ingested_deposits ${whereClause}
         ORDER BY block_number ASC, log_index ASC, tx_hash ASC`
      )
      .all(cid, settler);

    return rows.map((r) => ({
      chainId: Number(r.chain_id),
      settlerAddress: String(r.settler_address),
      txHash: String(r.tx_hash),
      logIndex: Number(r.log_index),
      blockNumber: Number(r.block_number),
      blockHash: String(r.block_hash),
      userAddress: String(r.user_address),
      assetAddress: String(r.asset_address),
      amountWei: String(r.amount_wei),
      appliedBatchId: r.applied_batch_id !== null ? Number(r.applied_batch_id) : null,
      ingestedAt: String(r.ingested_at)
    }));
  }

  /**
   * Scoped ledger accessor enforcing strict TRADER vs PROTOCOL_FEE_VAULT separation.
   */
  public setScopedLedgerBalance(params: {
    chainId: number;
    settlerAddress: string;
    accountKind: AccountKind;
    accountAddress: string;
    assetAddress: string;
    balanceWei: string | bigint;
  }): void {
    const cid = normalizeChainId(params.chainId);
    const settler = normalizeSettlerAddress(params.settlerAddress);
    const account = normalizeAccountOrAssetAddress(params.accountAddress, "accountAddress");
    const asset = normalizeAccountOrAssetAddress(params.assetAddress, "assetAddress");
    const balanceWei = normalizeDecimalAmount(params.balanceWei, "balanceWei", true);

    this.runInTransaction(() => {
      const cfg = this.getProtocolConfig(cid, settler);
      if (!cfg) {
        throw new CustodyInvariantError(`Scope (${cid}, ${settler}) is not initialized`);
      }
      if (params.accountKind === "TRADER") {
        if (cfg.approvedFeeVault && account === cfg.approvedFeeVault) {
          throw new CustodyInvariantError(
            `System account collision: ${account} is the approved PROTOCOL_FEE_VAULT and cannot hold a TRADER balance`
          );
        }
        const vaultRow = this.db
          .prepare(
            `SELECT 1 FROM ledger_balances
             WHERE chain_id = ? AND settler_address = ? AND account_kind = 'PROTOCOL_FEE_VAULT' AND account_address = ?
             LIMIT 1`
          )
          .get(cid, settler, account);
        if (vaultRow) {
          throw new CustodyInvariantError(
            `System account collision: ${account} already exists as PROTOCOL_FEE_VAULT`
          );
        }
      } else {
        if (account === ethers.ZeroAddress) {
          throw new CustodyInvariantError("PROTOCOL_FEE_VAULT account cannot be the zero address");
        }
        if (cfg.approvedFeeVault && account !== cfg.approvedFeeVault) {
          throw new CustodyInvariantError(
            `Unauthorized fee vault ${account}: approved protocol fee vault is ${cfg.approvedFeeVault}`
          );
        }
        this.assertAddressNotUsedAsTraderInternal(cid, settler, account);
      }

      this.db
        .prepare(
          `INSERT INTO ledger_balances (
             chain_id, settler_address, account_kind, account_address, asset_address, balance_wei, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT (chain_id, settler_address, account_kind, account_address, asset_address)
           DO UPDATE SET balance_wei = excluded.balance_wei, updated_at = excluded.updated_at`
        )
        .run(cid, settler, params.accountKind, account, asset, balanceWei, new Date().toISOString());
    });
  }

  public getScopedLedgerBalances(
    chainId: number,
    settlerAddress: string
  ): StoredLedgerBalance[] {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const rows = this.db
      .prepare(
        `SELECT chain_id, settler_address, account_kind, account_address, asset_address, balance_wei, updated_at
         FROM ledger_balances
         WHERE chain_id = ? AND settler_address = ?
         ORDER BY account_kind ASC, account_address ASC, asset_address ASC`
      )
      .all(cid, settler);
    return rows.map((r) => ({
      chainId: Number(r.chain_id),
      settlerAddress: String(r.settler_address),
      accountKind: String(r.account_kind) as AccountKind,
      accountAddress: String(r.account_address),
      assetAddress: String(r.asset_address),
      balanceWei: String(r.balance_wei),
      updatedAt: String(r.updated_at)
    }));
  }

  public recordConsumedNonce(params: {
    chainId: number;
    settlerAddress: string;
    traderAddress: string;
    orderNonce: string | bigint;
    batchId: number;
  }): void {
    const cid = normalizeChainId(params.chainId);
    const settler = normalizeSettlerAddress(params.settlerAddress);
    const trader = normalizeAccountOrAssetAddress(params.traderAddress, "traderAddress");
    const orderNonce = normalizeDecimalAmount(params.orderNonce, "orderNonce", true);
    const batchId = normalizeNonNegativeSafeInt(params.batchId, "batchId");

    this.db
      .prepare(
        `INSERT INTO consumed_nonces (
           chain_id, settler_address, trader_address, order_nonce, batch_id, consumed_at
         ) VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(cid, settler, trader, orderNonce, batchId, new Date().toISOString());
  }

  public isNonceConsumed(
    chainId: number,
    settlerAddress: string,
    traderAddress: string,
    orderNonce: string | bigint
  ): boolean {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const trader = normalizeAccountOrAssetAddress(traderAddress, "traderAddress");
    const nonceStr = normalizeDecimalAmount(orderNonce, "orderNonce", true);
    const row = this.db
      .prepare(
        `SELECT 1 FROM consumed_nonces
         WHERE chain_id = ? AND settler_address = ? AND trader_address = ? AND order_nonce = ?`
      )
      .get(cid, settler, trader, nonceStr);
    return Boolean(row);
  }

  /**
   * Condition 1C + 1D: Persists the signed raw transaction, deterministic txHash,
   * commitment, DA payload, and approved feeVault BEFORE broadcast begins.
   */
  public prepareBatchSubmission(input: PrepareBatchSubmissionInput): BatchSubmissionRecord {
    const cid = normalizeChainId(input.chainId);
    const settler = normalizeSettlerAddress(input.settlerAddress);
    const batchId = normalizeNonNegativeSafeInt(input.batchId, "batchId");
    if (batchId <= 0) {
      throw new CustodyInvariantError(`batchId must be > 0, got ${batchId}`);
    }
    const epochId = normalizeNonNegativeSafeInt(input.epochId, "epochId");
    const prevCutoff = normalizeNonNegativeSafeInt(
      input.prevBatchCutoffBlock,
      "prevBatchCutoffBlock"
    );
    const cutoff = normalizeNonNegativeSafeInt(input.depositCutoffBlock, "depositCutoffBlock");
    if (cutoff < prevCutoff) {
      throw new CustodyInvariantError(
        `depositCutoffBlock (${cutoff}) cannot regress below prevBatchCutoffBlock (${prevCutoff})`
      );
    }
    const cutoffHash = normalizeHex32(input.depositCutoffHash, "depositCutoffHash");
    const feeVault = normalizeAccountOrAssetAddress(input.feeVault, "feeVault");
    const prevStateRoot = normalizeHex32(input.prevStateRoot, "prevStateRoot");
    const newStateRoot = normalizeHex32(input.newStateRoot, "newStateRoot");
    const withdrawalRoot = normalizeHex32(input.withdrawalRoot, "withdrawalRoot");
    const dataHash = normalizeHex32(input.dataHash, "dataHash");
    const daPayloadHex = normalizeHexBytes(input.daPayloadHex, "daPayloadHex");
    if (ethers.keccak256(daPayloadHex).toLowerCase() !== dataHash) {
      throw new CustodyInvariantError("dataHash does not match keccak256(daPayloadHex)");
    }
    const commitmentHash = normalizeHex32(input.commitmentHash, "commitmentHash");
    const signatureHex = normalizeHexBytes(input.signatureHex, "signatureHex");
    const sequencerSender = normalizeAccountOrAssetAddress(
      input.sequencerSender,
      "sequencerSender"
    );
    const txNonce = normalizeNonNegativeSafeInt(input.txNonce, "txNonce");
    const signedRawTx = normalizeHexBytes(input.signedRawTx, "signedRawTx");
    const computedTxHash = ethers.keccak256(signedRawTx).toLowerCase();

    if (input.txHash) {
      const providedTxHash = normalizeHex32(input.txHash, "txHash");
      if (providedTxHash !== computedTxHash) {
        throw new CustodyInvariantError(
          `Provided txHash (${providedTxHash}) does not match keccak256(signedRawTx) (${computedTxHash})`
        );
      }
    }

    return this.runInTransaction(() => {
      const cfg = this.getProtocolConfig(cid, settler);
      if (!cfg) {
        throw new CustodyInvariantError(`Scope (${cid}, ${settler}) is not initialized`);
      }
      if (cfg.approvedFeeVault && feeVault !== cfg.approvedFeeVault) {
        throw new CustodyInvariantError(
          `Unauthorized feeVault ${feeVault}: protocol approved feeVault is ${cfg.approvedFeeVault}`
        );
      }
      const rootFormatVersion =
        cfg.contractVersion === "V2_ACTIVE" ? 2 : cfg.contractVersion === "V1_READONLY" ? 1 : 0;
      if (rootFormatVersion === 0) {
        throw new CustodyInvariantError(`Unsupported contractVersion: ${String(cfg.contractVersion)}`);
      }

      const now = new Date().toISOString();
      this.db
        .prepare(
          `INSERT INTO batch_submissions (
             chain_id, settler_address, batch_id, epoch_id,
             prev_batch_cutoff_block, deposit_cutoff_block, deposit_cutoff_hash,
             fee_vault, prev_state_root, new_state_root, withdrawal_root,
             data_hash, da_payload_hex, commitment_hash, signature_hex,
             lifecycle_state, sequencer_sender, tx_nonce, signed_raw_tx, tx_hash,
             mined_block_number, mined_block_hash, finalized_block_number, finalized_block_hash,
             failure_reason, state_root_format_version, quarantined, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PREPARED', ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, ?, 0, ?, ?)`
        )
        .run(
          cid,
          settler,
          batchId,
          epochId,
          prevCutoff,
          cutoff,
          cutoffHash,
          feeVault,
          prevStateRoot,
          newStateRoot,
          withdrawalRoot,
          dataHash,
          daPayloadHex,
          commitmentHash,
          signatureHex,
          sequencerSender,
          txNonce,
          signedRawTx,
          computedTxHash,
          rootFormatVersion,
          now,
          now
        );

      const saved = this.getBatchSubmission(cid, settler, batchId);
      if (!saved) {
        throw new CustodyInvariantError("Failed to persist prepared batch submission");
      }
      return saved;
    });
  }

  public markBatchBroadcast(
    chainId: number,
    settlerAddress: string,
    batchId: number,
    observedTxHash?: string
  ): BatchSubmissionRecord {
    return this.runInTransaction(() => {
      const rec = this.requireBatchSubmission(chainId, settlerAddress, batchId);
      if (rec.quarantined) {
        throw new CustodyInvariantError(
          `Batch #${batchId} is quarantined (${rec.failureReason ?? "incompatible state root format"}) and cannot be broadcast`
        );
      }
      const cfg = this.getProtocolConfig(rec.chainId, rec.settlerAddress);
      if (cfg?.contractVersion === "V2_ACTIVE" && rec.stateRootFormatVersion !== 2) {
        throw new CustodyInvariantError(
          `Batch #${batchId} has legacy state_root_format_version=${rec.stateRootFormatVersion}; V2_ACTIVE requires format version 2`
        );
      }
      if (rec.lifecycleState !== "PREPARED") {
        throw new CustodyInvariantError(
          `Invalid lifecycle transition for batch #${batchId}: expected PREPARED -> BROADCAST, current=${rec.lifecycleState}`
        );
      }
      if (observedTxHash && normalizeHex32(observedTxHash, "observedTxHash") !== rec.txHash) {
        throw new CustodyInvariantError(
          `Broadcast txHash mismatch for batch #${batchId}: expected=${rec.txHash}, got=${observedTxHash}`
        );
      }
      this.db
        .prepare(
          `UPDATE batch_submissions
           SET lifecycle_state = 'BROADCAST', updated_at = ?
           WHERE chain_id = ? AND settler_address = ? AND batch_id = ?`
        )
        .run(new Date().toISOString(), rec.chainId, rec.settlerAddress, rec.batchId);
      return this.requireBatchSubmission(chainId, settlerAddress, batchId);
    });
  }

  public markBatchMined(
    chainId: number,
    settlerAddress: string,
    batchId: number,
    minedBlockNumber: number,
    minedBlockHash: string
  ): BatchSubmissionRecord {
    const bn = normalizeNonNegativeSafeInt(minedBlockNumber, "minedBlockNumber");
    const bh = normalizeHex32(minedBlockHash, "minedBlockHash");
    return this.runInTransaction(() => {
      const rec = this.requireBatchSubmission(chainId, settlerAddress, batchId);
      if (rec.quarantined) {
        throw new CustodyInvariantError(
          `Batch #${batchId} is quarantined (${rec.failureReason ?? "incompatible state root format"}) and cannot be mined`
        );
      }
      if (rec.lifecycleState !== "BROADCAST" && rec.lifecycleState !== "PREPARED") {
        throw new CustodyInvariantError(
          `Invalid lifecycle transition for batch #${batchId}: expected BROADCAST/PREPARED -> MINED, current=${rec.lifecycleState}`
        );
      }
      this.db
        .prepare(
          `UPDATE batch_submissions
           SET lifecycle_state = 'MINED', mined_block_number = ?, mined_block_hash = ?, updated_at = ?
           WHERE chain_id = ? AND settler_address = ? AND batch_id = ?`
        )
        .run(bn, bh, new Date().toISOString(), rec.chainId, rec.settlerAddress, rec.batchId);
      return this.requireBatchSubmission(chainId, settlerAddress, batchId);
    });
  }

  /**
   * Transitions MINED -> FINALIZED strictly after confirming the block exists in
   * canonical finalized_blocks with matching hash and the batch commitment matches.
   */
  public markBatchFinalized(
    chainId: number,
    settlerAddress: string,
    batchId: number,
    verifiedCommitmentDataHash: string
  ): BatchSubmissionRecord {
    const verifiedHash = normalizeHex32(verifiedCommitmentDataHash, "verifiedCommitmentDataHash");
    return this.runInTransaction(() => {
      const rec = this.requireBatchSubmission(chainId, settlerAddress, batchId);
      if (rec.lifecycleState !== "MINED") {
        throw new CustodyInvariantError(
          `Cannot finalize batch #${batchId} from state ${rec.lifecycleState}; must be MINED first`
        );
      }
      if (rec.minedBlockNumber === null || rec.minedBlockHash === null) {
        throw new CustodyInvariantError(`Batch #${batchId} is MINED without block metadata`);
      }
      if (verifiedHash !== rec.dataHash) {
        throw new CustodyInvariantError(
          `Finalized batch #${batchId} dataHash mismatch: stored=${rec.dataHash}, l1=${verifiedHash}`
        );
      }
      const finBlk = this.getFinalizedBlock(rec.chainId, rec.settlerAddress, rec.minedBlockNumber);
      if (!finBlk || finBlk.blockHash !== rec.minedBlockHash) {
        throw new DepositConflictError(
          `Cannot mark batch #${batchId} FINALIZED: mined block #${rec.minedBlockNumber} (${rec.minedBlockHash}) ` +
          `is not confirmed in finalized_blocks`
        );
      }

      const now = new Date().toISOString();
      this.db
        .prepare(
          `UPDATE batch_submissions
           SET lifecycle_state = 'FINALIZED',
               finalized_block_number = ?,
               finalized_block_hash = ?,
               updated_at = ?
           WHERE chain_id = ? AND settler_address = ? AND batch_id = ?`
        )
        .run(
          finBlk.blockNumber,
          finBlk.blockHash,
          now,
          rec.chainId,
          rec.settlerAddress,
          rec.batchId
        );

      this.db
        .prepare(
          `UPDATE sync_cursor
           SET last_batch_id = ?,
               last_batch_cutoff_block = ?,
               last_batch_cutoff_hash = ?,
               latest_state_root = ?,
               updated_at = ?
           WHERE chain_id = ? AND settler_address = ?`
        )
        .run(
          rec.batchId,
          rec.depositCutoffBlock,
          rec.depositCutoffHash,
          rec.newStateRoot,
          now,
          rec.chainId,
          rec.settlerAddress
        );

      return this.requireBatchSubmission(chainId, settlerAddress, batchId);
    });
  }

  public markBatchReverted(
    chainId: number,
    settlerAddress: string,
    batchId: number,
    reason: string,
    minedBlockNumber?: number,
    minedBlockHash?: string
  ): BatchSubmissionRecord {
    const bn =
      minedBlockNumber !== undefined
        ? normalizeNonNegativeSafeInt(minedBlockNumber, "minedBlockNumber")
        : null;
    const bh = minedBlockHash ? normalizeHex32(minedBlockHash, "minedBlockHash") : null;
    return this.runInTransaction(() => {
      const rec = this.requireBatchSubmission(chainId, settlerAddress, batchId);
      if (rec.lifecycleState === "FINALIZED") {
        throw new CustodyInvariantError(`Cannot revert already FINALIZED batch #${batchId}`);
      }
      this.db
        .prepare(
          `UPDATE batch_submissions
           SET lifecycle_state = 'FAILED_REVERTED',
               mined_block_number = COALESCE(?, mined_block_number),
               mined_block_hash = COALESCE(?, mined_block_hash),
               failure_reason = ?,
               updated_at = ?
           WHERE chain_id = ? AND settler_address = ? AND batch_id = ?`
        )
        .run(bn, bh, reason, new Date().toISOString(), rec.chainId, rec.settlerAddress, rec.batchId);
      return this.requireBatchSubmission(chainId, settlerAddress, batchId);
    });
  }

  public getBatchSubmission(
    chainId: number,
    settlerAddress: string,
    batchId: number
  ): BatchSubmissionRecord | null {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const bid = normalizeNonNegativeSafeInt(batchId, "batchId");
    const row = this.db
      .prepare(
        `SELECT * FROM batch_submissions WHERE chain_id = ? AND settler_address = ? AND batch_id = ?`
      )
      .get(cid, settler, bid);
    return row ? this.mapBatchSubmissionRow(row) : null;
  }

  public getUnfinalizedBatchSubmissions(
    chainId: number,
    settlerAddress: string
  ): BatchSubmissionRecord[] {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const rows = this.db
      .prepare(
        `SELECT * FROM batch_submissions
         WHERE chain_id = ? AND settler_address = ?
           AND lifecycle_state IN ('PREPARED', 'BROADCAST', 'MINED')
         ORDER BY batch_id ASC`
      )
      .all(cid, settler);
    return rows.map((r) => this.mapBatchSubmissionRow(r));
  }

  private requireBatchSubmission(
    chainId: number,
    settlerAddress: string,
    batchId: number
  ): BatchSubmissionRecord {
    const rec = this.getBatchSubmission(chainId, settlerAddress, batchId);
    if (!rec) {
      throw new CustodyInvariantError(
        `Batch submission #${batchId} not found for (${chainId}, ${settlerAddress})`
      );
    }
    return rec;
  }

  private mapBatchSubmissionRow(r: Record<string, unknown>): BatchSubmissionRecord {
    return {
      chainId: Number(r.chain_id),
      settlerAddress: String(r.settler_address),
      batchId: Number(r.batch_id),
      epochId: Number(r.epoch_id),
      prevBatchCutoffBlock: Number(r.prev_batch_cutoff_block),
      depositCutoffBlock: Number(r.deposit_cutoff_block),
      depositCutoffHash: String(r.deposit_cutoff_hash),
      feeVault: String(r.fee_vault),
      prevStateRoot: String(r.prev_state_root),
      newStateRoot: String(r.new_state_root),
      withdrawalRoot: String(r.withdrawal_root),
      dataHash: String(r.data_hash),
      daPayloadHex: String(r.da_payload_hex),
      commitmentHash: String(r.commitment_hash),
      signatureHex: String(r.signature_hex),
      lifecycleState: String(r.lifecycle_state) as BatchLifecycleState,
      sequencerSender: String(r.sequencer_sender),
      txNonce: Number(r.tx_nonce),
      signedRawTx: String(r.signed_raw_tx),
      txHash: String(r.tx_hash),
      minedBlockNumber: r.mined_block_number !== null ? Number(r.mined_block_number) : null,
      minedBlockHash: r.mined_block_hash !== null ? String(r.mined_block_hash) : null,
      finalizedBlockNumber:
        r.finalized_block_number !== null ? Number(r.finalized_block_number) : null,
      finalizedBlockHash: r.finalized_block_hash !== null ? String(r.finalized_block_hash) : null,
      failureReason: r.failure_reason !== null ? String(r.failure_reason) : null,
      stateRootFormatVersion: Number(r.state_root_format_version ?? 1),
      quarantined: Number(r.quarantined ?? 0) === 1,
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at)
    };
  }

  // ============================================================================
  // Trusted CometBFT Light-Client Checkpoint Persistence (Defect #2)
  // ============================================================================

  public initializeTrustedCheckpoint(
    checkpoint: Omit<TrustedCheckpointRecord, "updatedAt">
  ): TrustedCheckpointRecord {
    const cid = normalizeChainId(checkpoint.chainId);
    const settler = normalizeSettlerAddress(checkpoint.settlerAddress);

    return this.runInTransaction(() => {
      const existing = this.getTrustedCheckpoint(cid, settler);
      if (existing) {
        if (existing.cosmosChainId !== checkpoint.cosmosChainId) {
          throw new CustodyInvariantError(
            `Trusted checkpoint cosmosChainId mismatch for (${cid}, ${settler}): stored=${existing.cosmosChainId}, requested=${checkpoint.cosmosChainId}`
          );
        }
        if (
          existing.trustedHeight === checkpoint.trustedHeight &&
          (existing.trustedBlockHash !== normalizeHex32(checkpoint.trustedBlockHash, "trustedBlockHash") ||
            existing.trustedValidatorsHash !==
            normalizeHex32(checkpoint.trustedValidatorsHash, "trustedValidatorsHash"))
        ) {
          throw new DepositConflictError(
            `Pinned checkpoint mismatch at #${checkpoint.trustedHeight}: stored=(${existing.trustedBlockHash}, ${existing.trustedValidatorsHash}), ` +
            `requested=(${checkpoint.trustedBlockHash}, ${checkpoint.trustedValidatorsHash})`
          );
        }
        // Preserve already-advanced trusted checkpoint rather than silently rolling back
        return existing;
      }

      this.upsertTrustedCheckpointInternal(checkpoint, new Date().toISOString());
      const created = this.getTrustedCheckpoint(cid, settler);
      if (!created) {
        throw new CustodyInvariantError("Failed to persist initial trusted checkpoint");
      }
      return created;
    });
  }

  private upsertTrustedCheckpointInternal(
    cp: Omit<TrustedCheckpointRecord, "updatedAt">,
    nowIso: string
  ): void {
    const cid = normalizeChainId(cp.chainId);
    const settler = normalizeSettlerAddress(cp.settlerAddress);
    const height = normalizeNonNegativeSafeInt(cp.trustedHeight, "trustedHeight");
    const timeMs = normalizeNonNegativeSafeInt(cp.trustedTimeMs, "trustedTimeMs");
    const blockHash = normalizeHex32(cp.trustedBlockHash, "trustedBlockHash");
    const appHash = normalizeHex32(cp.trustedAppHash, "trustedAppHash");
    const valsHash = normalizeHex32(cp.trustedValidatorsHash, "trustedValidatorsHash");
    const nextValsHash = normalizeHex32(
      cp.trustedNextValidatorsHash,
      "trustedNextValidatorsHash"
    );

    if (!cp.cosmosChainId || typeof cp.cosmosChainId !== "string") {
      throw new CustodyInvariantError("Trusted checkpoint requires non-empty cosmosChainId");
    }
    if (!Number.isSafeInteger(cp.trustingPeriodMs) || cp.trustingPeriodMs <= 0) {
      throw new CustodyInvariantError(`Invalid trustingPeriodMs: ${cp.trustingPeriodMs}`);
    }
    if (
      !Number.isSafeInteger(cp.trustLevelNumerator) ||
      !Number.isSafeInteger(cp.trustLevelDenominator) ||
      cp.trustLevelNumerator < 1 ||
      cp.trustLevelDenominator <= cp.trustLevelNumerator ||
      cp.trustLevelNumerator * 3 < cp.trustLevelDenominator
    ) {
      throw new CustodyInvariantError(
        `Invalid CometBFT trust level ${cp.trustLevelNumerator}/${cp.trustLevelDenominator}: must be in [1/3, 1)`
      );
    }
    if (!Array.isArray(cp.trustedValidators) || cp.trustedValidators.length === 0) {
      throw new CustodyInvariantError("Trusted checkpoint must persist complete validator set");
    }

    this.db
      .prepare(
        `INSERT INTO trusted_checkpoints (
           chain_id, settler_address, cosmos_chain_id,
           trusted_height, trusted_time_iso, trusted_time_ms,
           trusted_block_hash, trusted_app_hash,
           trusted_validators_hash, trusted_next_validators_hash,
           trusted_signed_header_json, trusted_validators_json,
           trusting_period_ms, trust_level_numerator, trust_level_denominator, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (chain_id, settler_address) DO UPDATE SET
           cosmos_chain_id = excluded.cosmos_chain_id,
           trusted_height = excluded.trusted_height,
           trusted_time_iso = excluded.trusted_time_iso,
           trusted_time_ms = excluded.trusted_time_ms,
           trusted_block_hash = excluded.trusted_block_hash,
           trusted_app_hash = excluded.trusted_app_hash,
           trusted_validators_hash = excluded.trusted_validators_hash,
           trusted_next_validators_hash = excluded.trusted_next_validators_hash,
           trusted_signed_header_json = excluded.trusted_signed_header_json,
           trusted_validators_json = excluded.trusted_validators_json,
           trusting_period_ms = excluded.trusting_period_ms,
           trust_level_numerator = excluded.trust_level_numerator,
           trust_level_denominator = excluded.trust_level_denominator,
           updated_at = excluded.updated_at`
      )
      .run(
        cid,
        settler,
        cp.cosmosChainId,
        height,
        cp.trustedTimeIso,
        timeMs,
        blockHash,
        appHash,
        valsHash,
        nextValsHash,
        cp.trustedSignedHeaderJson,
        JSON.stringify(cp.trustedValidators),
        cp.trustingPeriodMs,
        cp.trustLevelNumerator,
        cp.trustLevelDenominator,
        nowIso
      );
  }

  public getTrustedCheckpoint(
    chainId: number,
    settlerAddress: string
  ): TrustedCheckpointRecord | null {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const r = this.db
      .prepare(
        `SELECT * FROM trusted_checkpoints WHERE chain_id = ? AND settler_address = ?`
      )
      .get(cid, settler);
    if (!r) return null;
    return {
      chainId: Number(r.chain_id),
      settlerAddress: String(r.settler_address),
      cosmosChainId: String(r.cosmos_chain_id),
      trustedHeight: Number(r.trusted_height),
      trustedTimeIso: String(r.trusted_time_iso),
      trustedTimeMs: Number(r.trusted_time_ms),
      trustedBlockHash: String(r.trusted_block_hash),
      trustedAppHash: String(r.trusted_app_hash),
      trustedValidatorsHash: String(r.trusted_validators_hash),
      trustedNextValidatorsHash: String(r.trusted_next_validators_hash),
      trustedSignedHeaderJson: String(r.trusted_signed_header_json),
      trustedValidators: JSON.parse(
        String(r.trusted_validators_json)
      ) as TrustedCometValidatorSnapshot[],
      trustingPeriodMs: Number(r.trusting_period_ms),
      trustLevelNumerator: Number(r.trust_level_numerator),
      trustLevelDenominator: Number(r.trust_level_denominator),
      updatedAt: String(r.updated_at)
    };
  }

  // ============================================================================
  // Historical Audit Scheduling & Persistent Sweep Accounting
  // ============================================================================

  private static readonly ELIGIBLE_CUTOFF_STATES_SQL =
    "lifecycle_state IN ('PREPARED', 'BROADCAST', 'MINED', 'FINALIZED')";

  private ensureHistoricalAuditStateInternal(
    chainId: number,
    settlerAddress: string,
    nowIso = new Date().toISOString()
  ): HistoricalAuditStateRecord {
    const existing = this.getHistoricalAuditState(chainId, settlerAddress);
    if (existing) return existing;

    this.db
      .prepare(
        `INSERT INTO historical_audit_state (
           chain_id, settler_address, current_sweep_id,
           last_deposit_block, last_deposit_tx_hash, last_deposit_log_index,
           completed_sweeps, last_audit_at
         ) VALUES (?, ?, 1, 0, ?, -1, 0, ?)`
      )
      .run(chainId, settlerAddress, ethers.ZeroHash, nowIso);

    return this.getHistoricalAuditState(chainId, settlerAddress)!;
  }

  public getDepositsCount(chainId: number, settlerAddress: string): number {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const row = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM ingested_deposits WHERE chain_id = ? AND settler_address = ?`
      )
      .get(cid, settler);
    return Number(row?.cnt ?? 0);
  }

  public getHistoricalAuditState(
    chainId: number,
    settlerAddress: string
  ): HistoricalAuditStateRecord | null {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const r = this.db
      .prepare(
        `SELECT * FROM historical_audit_state WHERE chain_id = ? AND settler_address = ?`
      )
      .get(cid, settler);
    if (!r) return null;
    return {
      chainId: Number(r.chain_id),
      settlerAddress: String(r.settler_address),
      currentSweepId: Number(r.current_sweep_id ?? 1),
      lastDepositBlock: Number(r.last_deposit_block),
      lastDepositTxHash: String(r.last_deposit_tx_hash),
      lastDepositLogIndex: Number(r.last_deposit_log_index),
      completedSweeps: Number(r.completed_sweeps),
      lastAuditAt: String(r.last_audit_at)
    };
  }

  public getHistoricalAuditPendingCounts(
    chainId: number,
    settlerAddress: string
  ): HistoricalAuditPendingCounts {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    return this.runInTransaction(() => this.computeAuditPendingCountsInternal(cid, settler));
  }

  private computeAuditPendingCountsInternal(
    chainId: number,
    settlerAddress: string
  ): HistoricalAuditPendingCounts {
    const state = this.ensureHistoricalAuditStateInternal(chainId, settlerAddress);
    const depOutRow = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM ingested_deposits
         WHERE chain_id = ? AND settler_address = ? AND last_audited_sweep < ?`
      )
      .get(chainId, settlerAddress, state.currentSweepId);
    const depTotRow = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM ingested_deposits
         WHERE chain_id = ? AND settler_address = ?`
      )
      .get(chainId, settlerAddress);
    const cutOutRow = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM batch_submissions
         WHERE chain_id = ? AND settler_address = ?
           AND ${CustodyStore.ELIGIBLE_CUTOFF_STATES_SQL}
           AND last_audited_sweep < ?`
      )
      .get(chainId, settlerAddress, state.currentSweepId);
    const cutTotRow = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM batch_submissions
         WHERE chain_id = ? AND settler_address = ?
           AND ${CustodyStore.ELIGIBLE_CUTOFF_STATES_SQL}`
      )
      .get(chainId, settlerAddress);

    const outstandingDeposits = Number(depOutRow?.cnt ?? 0);
    const outstandingCutoffs = Number(cutOutRow?.cnt ?? 0);
    const totalDeposits = Number(depTotRow?.cnt ?? 0);
    const totalCutoffs = Number(cutTotRow?.cnt ?? 0);
    const totalOutstanding = outstandingDeposits + outstandingCutoffs;

    return {
      currentSweepId: state.currentSweepId,
      completedSweeps: state.completedSweeps,
      outstandingDeposits,
      outstandingCutoffs,
      totalOutstanding,
      totalDeposits,
      totalCutoffs,
      isComplete: totalOutstanding === 0
    };
  }

  /**
   * Retrieves the next deterministic slice of unaudited deposits (ordered by
   * (block_number, log_index, tx_hash)) and unaudited eligible batch cutoffs
   * (ordered by batch_id) belonging to the active audit sweep.
   */
  public getNextUnauditedHistoricalSlice(
    chainId: number,
    settlerAddress: string,
    depositLimit: number,
    cutoffLimit: number
  ): {
    sweepId: number;
    deposits: StoredDepositRecord[];
    cutoffs: BatchCutoffAuditRecord[];
    pendingBefore: HistoricalAuditPendingCounts;
  } {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const dLimit = normalizeNonNegativeSafeInt(depositLimit, "depositLimit");
    const cLimit = normalizeNonNegativeSafeInt(cutoffLimit, "cutoffLimit");
    if (dLimit <= 0 || cLimit <= 0) {
      throw new CustodyInvariantError("depositLimit and cutoffLimit must be > 0");
    }

    return this.runInTransaction(() => {
      const pendingBefore = this.computeAuditPendingCountsInternal(cid, settler);
      const depRows = this.db
        .prepare(
          `SELECT chain_id, settler_address, tx_hash, log_index, block_number, block_hash,
                  user_address, asset_address, amount_wei, applied_batch_id, ingested_at
           FROM ingested_deposits
           WHERE chain_id = ? AND settler_address = ? AND last_audited_sweep < ?
           ORDER BY block_number ASC, log_index ASC, tx_hash ASC
           LIMIT ?`
        )
        .all(cid, settler, pendingBefore.currentSweepId, dLimit);

      const cutRows = this.db
        .prepare(
          `SELECT batch_id, prev_batch_cutoff_block, deposit_cutoff_block, deposit_cutoff_hash,
                  lifecycle_state, last_audited_sweep
           FROM batch_submissions
           WHERE chain_id = ? AND settler_address = ?
             AND ${CustodyStore.ELIGIBLE_CUTOFF_STATES_SQL}
             AND last_audited_sweep < ?
           ORDER BY batch_id ASC
           LIMIT ?`
        )
        .all(cid, settler, pendingBefore.currentSweepId, cLimit);

      return {
        sweepId: pendingBefore.currentSweepId,
        deposits: depRows.map((r) => ({
          chainId: Number(r.chain_id),
          settlerAddress: String(r.settler_address),
          txHash: String(r.tx_hash),
          logIndex: Number(r.log_index),
          blockNumber: Number(r.block_number),
          blockHash: String(r.block_hash),
          userAddress: String(r.user_address),
          assetAddress: String(r.asset_address),
          amountWei: String(r.amount_wei),
          appliedBatchId: r.applied_batch_id !== null ? Number(r.applied_batch_id) : null,
          ingestedAt: String(r.ingested_at)
        })),
        cutoffs: cutRows.map((r) => ({
          batchId: Number(r.batch_id),
          prevBatchCutoffBlock: Number(r.prev_batch_cutoff_block),
          depositCutoffBlock: Number(r.deposit_cutoff_block),
          depositCutoffHash: String(r.deposit_cutoff_hash),
          lifecycleState: String(r.lifecycle_state) as BatchLifecycleState,
          lastAuditedSweep: Number(r.last_audited_sweep)
        })),
        pendingBefore
      };
    });
  }

  /**
   * Atomically marks ONLY the exact verified deposit and cutoff rows as audited for `sweepId`.
   * Any concurrently inserted records keep last_audited_sweep = 0 and stay outstanding.
   * Sweep completion is atomic and idempotent (cannot double-complete the same sweepId).
   */
  public markHistoricalAuditSliceCompleted(params: {
    chainId: number;
    settlerAddress: string;
    sweepId: number;
    verifiedDeposits: Array<{ blockNumber: number; txHash: string; logIndex: number }>;
    verifiedCutoffBatchIds: number[];
  }): HistoricalAuditPendingCounts {
    const cid = normalizeChainId(params.chainId);
    const settler = normalizeSettlerAddress(params.settlerAddress);
    const sweepId = normalizeNonNegativeSafeInt(params.sweepId, "sweepId");
    if (sweepId <= 0) {
      throw new CustodyInvariantError(`sweepId must be >= 1, got ${sweepId}`);
    }

    return this.runInTransaction(() => {
      const state = this.ensureHistoricalAuditStateInternal(cid, settler);
      if (state.currentSweepId !== sweepId) {
        throw new CustodyInvariantError(
          `Audit sweep mismatch: expected current_sweep_id=${state.currentSweepId}, got=${sweepId}`
        );
      }

      const markDepStmt = this.db.prepare(
        `UPDATE ingested_deposits
         SET last_audited_sweep = ?
         WHERE chain_id = ? AND settler_address = ? AND tx_hash = ? AND log_index = ? AND last_audited_sweep < ?`
      );
      for (const dep of params.verifiedDeposits) {
        markDepStmt.run(
          sweepId,
          cid,
          settler,
          normalizeHex32(dep.txHash, "dep.txHash"),
          normalizeNonNegativeSafeInt(dep.logIndex, "dep.logIndex"),
          sweepId
        );
      }

      const markCutStmt = this.db.prepare(
        `UPDATE batch_submissions
         SET last_audited_sweep = ?
         WHERE chain_id = ? AND settler_address = ? AND batch_id = ?
           AND ${CustodyStore.ELIGIBLE_CUTOFF_STATES_SQL}
           AND last_audited_sweep < ?`
      );
      for (const bid of params.verifiedCutoffBatchIds) {
        markCutStmt.run(
          sweepId,
          cid,
          settler,
          normalizeNonNegativeSafeInt(bid, "cutoffBatchId"),
          sweepId
        );
      }

      const after = this.computeAuditPendingCountsInternal(cid, settler);
      const now = new Date().toISOString();
      const lastDep =
        params.verifiedDeposits.length > 0
          ? params.verifiedDeposits[params.verifiedDeposits.length - 1]
          : null;

      // Complete sweep atomically and idempotently only when zero records remain unaudited
      // and there was at least one record (or completedSweeps < sweepId only on actual records)
      const shouldCompleteSweep =
        after.totalOutstanding === 0 &&
        after.completedSweeps < sweepId &&
        (after.totalDeposits > 0 || after.totalCutoffs > 0);

      const nextCompletedSweeps = shouldCompleteSweep ? sweepId : after.completedSweeps;

      this.db
        .prepare(
          `UPDATE historical_audit_state
           SET last_deposit_block = ?,
               last_deposit_tx_hash = ?,
               last_deposit_log_index = ?,
               completed_sweeps = ?,
               last_audit_at = ?
           WHERE chain_id = ? AND settler_address = ?`
        )
        .run(
          lastDep ? lastDep.blockNumber : state.lastDepositBlock,
          lastDep ? normalizeHex32(lastDep.txHash, "lastDep.txHash") : state.lastDepositTxHash,
          lastDep ? lastDep.logIndex : state.lastDepositLogIndex,
          nextCompletedSweeps,
          now,
          cid,
          settler
        );

      return this.computeAuditPendingCountsInternal(cid, settler);
    });
  }

  /**
   * Starts a fresh periodic audit generation (current_sweep_id = completed_sweeps + 1).
   * Refuses to open a new sweep if any record in the active sweep remains unaudited.
   */
  public startNextHistoricalAuditSweep(
    chainId: number,
    settlerAddress: string
  ): HistoricalAuditPendingCounts {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);

    return this.runInTransaction(() => {
      const counts = this.computeAuditPendingCountsInternal(cid, settler);
      if (!counts.isComplete) {
        throw new CustodyInvariantError(
          `Cannot start next audit sweep: sweep #${counts.currentSweepId} still has ` +
          `${counts.outstandingDeposits} deposits and ${counts.outstandingCutoffs} cutoffs unaudited`
        );
      }
      const nextSweepId = Math.max(counts.currentSweepId, counts.completedSweeps) + 1;
      this.db
        .prepare(
          `UPDATE historical_audit_state
           SET current_sweep_id = ?, last_audit_at = ?
           WHERE chain_id = ? AND settler_address = ?`
        )
        .run(nextSweepId, new Date().toISOString(), cid, settler);

      return this.computeAuditPendingCountsInternal(cid, settler);
    });
  }

  public getBatchCutoffRecords(
    chainId: number,
    settlerAddress: string
  ): BatchCutoffAuditRecord[] {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const rows = this.db
      .prepare(
        `SELECT batch_id, prev_batch_cutoff_block, deposit_cutoff_block, deposit_cutoff_hash,
                lifecycle_state, last_audited_sweep
         FROM batch_submissions
         WHERE chain_id = ? AND settler_address = ?
           AND ${CustodyStore.ELIGIBLE_CUTOFF_STATES_SQL}
         ORDER BY batch_id ASC`
      )
      .all(cid, settler);
    return rows.map((r) => ({
      batchId: Number(r.batch_id),
      prevBatchCutoffBlock: Number(r.prev_batch_cutoff_block),
      depositCutoffBlock: Number(r.deposit_cutoff_block),
      depositCutoffHash: String(r.deposit_cutoff_hash),
      lifecycleState: String(r.lifecycle_state) as BatchLifecycleState,
      lastAuditedSweep: Number(r.last_audited_sweep ?? 0)
    }));
  }

  /**
   * Assigns previously ingested deposits within (prevBatchCutoffBlock, depositCutoffBlock]
   * to an already FINALIZED batch submission record. Preserves historical rows for continuous auditing.
   */
  public bindIngestedDepositsToFinalizedBatch(
    chainId: number,
    settlerAddress: string,
    batchId: number
  ): number {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const bid = normalizeNonNegativeSafeInt(batchId, "batchId");

    return this.runInTransaction(() => {
      const sub = this.requireBatchSubmission(cid, settler, bid);
      if (sub.lifecycleState !== "FINALIZED") {
        throw new CustodyInvariantError(
          `Cannot bind deposits to batch #${bid} in state ${sub.lifecycleState}; must be FINALIZED`
        );
      }
      const res = this.db
        .prepare(
          `UPDATE ingested_deposits
           SET applied_batch_id = ?
           WHERE chain_id = ? AND settler_address = ?
             AND applied_batch_id IS NULL
             AND block_number <= ?`
        )
        .run(bid, cid, settler, sub.depositCutoffBlock);
      return Number(res.changes);
    });
  }

  // ============================================================================
  // Stage 6.2B: Custody Accounting — Deposit Crediting, Fill Application,
  //             Withdrawal Liabilities, and Asset-by-Asset Solvency
  // ============================================================================

  /**
   * Retrieves unassigned deposits within the half-open cutoff interval
   * (prevBatchCutoffBlock, depositCutoffBlock] ordered deterministically
   * by (block_number ASC, log_index ASC, tx_hash ASC).
   *
   * Does NOT modify any rows — purely a read query used by creditDepositsForBatch.
   */
  public getUnassignedDepositsInCutoff(
    chainId: number,
    settlerAddress: string,
    prevBatchCutoffBlock: number,
    depositCutoffBlock: number
  ): StoredDepositRecord[] {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const prevCutoff = normalizeNonNegativeSafeInt(prevBatchCutoffBlock, "prevBatchCutoffBlock");
    const cutoff = normalizeNonNegativeSafeInt(depositCutoffBlock, "depositCutoffBlock");
    if (cutoff < prevCutoff) {
      throw new CustodyInvariantError(
        `depositCutoffBlock (${cutoff}) < prevBatchCutoffBlock (${prevCutoff})`
      );
    }

    const rows = this.db
      .prepare(
        `SELECT chain_id, settler_address, tx_hash, log_index, block_number, block_hash,
                user_address, asset_address, amount_wei, applied_batch_id, ingested_at
         FROM ingested_deposits
         WHERE chain_id = ? AND settler_address = ?
           AND applied_batch_id IS NULL
           AND block_number > ?
           AND block_number <= ?
         ORDER BY block_number ASC, log_index ASC, tx_hash ASC`
      )
      .all(cid, settler, prevCutoff, cutoff);

    return rows.map((r) => ({
      chainId: Number(r.chain_id),
      settlerAddress: String(r.settler_address),
      txHash: String(r.tx_hash),
      logIndex: Number(r.log_index),
      blockNumber: Number(r.block_number),
      blockHash: String(r.block_hash),
      userAddress: String(r.user_address),
      assetAddress: String(r.asset_address),
      amountWei: String(r.amount_wei),
      appliedBatchId: r.applied_batch_id !== null ? Number(r.applied_batch_id) : null,
      ingestedAt: String(r.ingested_at)
    }));
  }

  /**
   * Atomically binds unassigned deposits within the batch's cutoff interval AND
   * credits the corresponding trader TRADER balances in ledger_balances.
   *
   * Ordering: deposits are credited in deterministic (block_number, log_index, tx_hash) order.
   * Idempotency: deposits already assigned to this batchId are skipped (no double-credit).
   * Safety: deposits already assigned to a DIFFERENT batchId cause a CustodyInvariantError.
   *
   * Returns the list of deposits that were credited (newly bound).
   */
  public creditDepositsForBatch(
    chainId: number,
    settlerAddress: string,
    batchId: number
  ): { creditedDeposits: StoredDepositRecord[]; totalCreditedByAsset: Map<string, bigint> } {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const bid = normalizeNonNegativeSafeInt(batchId, "batchId");
    if (bid <= 0) {
      throw new CustodyInvariantError(`batchId must be > 0, got ${bid}`);
    }

    return this.runInTransaction(() => {
      const sub = this.requireBatchSubmission(cid, settler, bid);
      if (sub.lifecycleState !== "FINALIZED") {
        throw new CustodyInvariantError(
          `Cannot credit deposits for batch #${bid} in state ${sub.lifecycleState}; must be FINALIZED`
        );
      }

      // Retrieve ALL deposits in the cutoff window (block_number > prevCutoff AND block_number <= cutoff)
      const deposits = this.db
        .prepare(
          `SELECT chain_id, settler_address, tx_hash, log_index, block_number, block_hash,
                  user_address, asset_address, amount_wei, applied_batch_id, ingested_at
           FROM ingested_deposits
           WHERE chain_id = ? AND settler_address = ?
             AND block_number > ?
             AND block_number <= ?
           ORDER BY block_number ASC, log_index ASC, tx_hash ASC`
        )
        .all(cid, settler, sub.prevBatchCutoffBlock, sub.depositCutoffBlock);

      const creditedDeposits: StoredDepositRecord[] = [];
      const totalCreditedByAsset = new Map<string, bigint>();
      const now = new Date().toISOString();

      for (const r of deposits) {
        const existingBatchId = r.applied_batch_id !== null ? Number(r.applied_batch_id) : null;

        if (existingBatchId !== null && existingBatchId !== bid) {
          throw new CustodyInvariantError(
            `Deposit (${r.tx_hash}:${r.log_index}) already assigned to batch #${existingBatchId}, ` +
            `cannot re-assign to batch #${bid}`
          );
        }

        if (existingBatchId === bid) {
          // Already bound to this batch — skip (idempotent)
          continue;
        }

        // Bind deposit to this batch
        this.db
          .prepare(
            `UPDATE ingested_deposits
             SET applied_batch_id = ?
             WHERE chain_id = ? AND settler_address = ? AND tx_hash = ? AND log_index = ?`
          )
          .run(bid, cid, settler, String(r.tx_hash), Number(r.log_index));

        // Credit the trader's balance
        const userAddress = String(r.user_address);
        const assetAddress = String(r.asset_address);
        const amountWei = BigInt(String(r.amount_wei));

        this.creditLedgerBalanceInternal(cid, settler, "TRADER", userAddress, assetAddress, amountWei, now);

        // Track totals
        const assetKey = assetAddress.toLowerCase();
        totalCreditedByAsset.set(assetKey, (totalCreditedByAsset.get(assetKey) ?? 0n) + amountWei);

        creditedDeposits.push({
          chainId: Number(r.chain_id),
          settlerAddress: String(r.settler_address),
          txHash: String(r.tx_hash),
          logIndex: Number(r.log_index),
          blockNumber: Number(r.block_number),
          blockHash: String(r.block_hash),
          userAddress,
          assetAddress,
          amountWei: String(r.amount_wei),
          appliedBatchId: bid,
          ingestedAt: String(r.ingested_at)
        });
      }

      return { creditedDeposits, totalCreditedByAsset };
    });
  }

  /**
   * Applies a batch of trade fills to the persistent ledger:
   * - BUY fills: debit quote from buyer, credit base to buyer
   * - SELL fills: debit base from seller, credit net quote to seller, credit fee to fee vault
   * - Records consumed nonces
   *
   * All operations are atomic. Insufficient balance causes CustodyInvariantError.
   * Duplicate nonces cause CustodyInvariantError.
   */
  public applyBatchFills(params: {
    chainId: number;
    settlerAddress: string;
    batchId: number;
    fills: Array<{
      trader: string;
      side: "BUY" | "SELL";
      baseToken: string;
      quoteToken: string;
      baseAmountFilled: bigint;
      quoteAmountFilled: bigint;
      feeAmount: bigint;
      orderNonce: number | bigint;
    }>;
    feeVault: string;
  }): { fillsApplied: number; noncesConsumed: number } {
    const cid = normalizeChainId(params.chainId);
    const settler = normalizeSettlerAddress(params.settlerAddress);
    const bid = normalizeNonNegativeSafeInt(params.batchId, "batchId");
    if (bid <= 0) {
      throw new CustodyInvariantError(`batchId must be > 0, got ${bid}`);
    }
    const feeVault = normalizeAccountOrAssetAddress(params.feeVault, "feeVault");
    if (feeVault === ethers.ZeroAddress) {
      throw new CustodyInvariantError("feeVault cannot be the zero address");
    }

    return this.runInTransaction(() => {
      const cfg = this.getProtocolConfig(cid, settler);
      if (!cfg) {
        throw new CustodyInvariantError(`Scope (${cid}, ${settler}) is not initialized`);
      }
      if (cfg.approvedFeeVault && feeVault !== cfg.approvedFeeVault) {
        throw new CustodyInvariantError(
          `Unauthorized feeVault ${feeVault}: protocol approved feeVault is ${cfg.approvedFeeVault}`
        );
      }
      this.assertAddressNotUsedAsTraderInternal(cid, settler, feeVault);

      const now = new Date().toISOString();
      let fillsApplied = 0;
      let noncesConsumed = 0;

      for (const fill of params.fills) {
        const trader = normalizeAccountOrAssetAddress(fill.trader, "fill.trader");
        if (trader === feeVault) {
          throw new CustodyInvariantError(
            `System account collision: ${trader} is PROTOCOL_FEE_VAULT and cannot execute TRADER fills`
          );
        }
        const baseToken = normalizeAccountOrAssetAddress(fill.baseToken, "fill.baseToken");
        const quoteToken = normalizeAccountOrAssetAddress(fill.quoteToken, "fill.quoteToken");

        if (fill.baseAmountFilled <= 0n) {
          throw new CustodyInvariantError(`Fill baseAmountFilled must be > 0`);
        }
        if (fill.quoteAmountFilled < 0n) {
          throw new CustodyInvariantError(`Fill quoteAmountFilled must be >= 0`);
        }
        if (fill.feeAmount < 0n) {
          throw new CustodyInvariantError(`Fill feeAmount must be >= 0`);
        }

        // Check nonce uniqueness
        const nonceBig = BigInt(fill.orderNonce);
        if (this.isNonceConsumed(cid, settler, trader, nonceBig)) {
          throw new CustodyInvariantError(
            `Duplicate nonce: trader ${trader} orderNonce ${nonceBig} already consumed`
          );
        }

        if (fill.side === "BUY") {
          // Buyer pays quote, receives base
          this.debitLedgerBalanceInternal(cid, settler, "TRADER", trader, quoteToken, fill.quoteAmountFilled, now);
          this.creditLedgerBalanceInternal(cid, settler, "TRADER", trader, baseToken, fill.baseAmountFilled, now);
        } else {
          // Seller pays base, receives net quote (after fee)
          this.debitLedgerBalanceInternal(cid, settler, "TRADER", trader, baseToken, fill.baseAmountFilled, now);
          this.creditLedgerBalanceInternal(cid, settler, "TRADER", trader, quoteToken, fill.quoteAmountFilled, now);
          if (fill.feeAmount > 0n) {
            this.creditLedgerBalanceInternal(cid, settler, "PROTOCOL_FEE_VAULT", feeVault, quoteToken, fill.feeAmount, now);
          }
        }

        // Record consumed nonce
        this.recordConsumedNonce({
          chainId: cid,
          settlerAddress: settler,
          traderAddress: trader,
          orderNonce: nonceBig,
          batchId: bid
        });
        noncesConsumed++;
        fillsApplied++;
      }

      return { fillsApplied, noncesConsumed };
    });
  }

  /**
   * Records withdrawal liabilities by debiting trader balances and persisting
   * withdrawal leaf records for later L1 execution proof.
   *
   * Insufficient balance causes CustodyInvariantError.
   */
  public applyWithdrawals(params: {
    chainId: number;
    settlerAddress: string;
    batchId: number;
    withdrawals: Array<{
      index: number;
      recipient: string;
      asset: string;
      amount: bigint;
      leafHash: string;
    }>;
  }): { withdrawalsApplied: number } {
    const cid = normalizeChainId(params.chainId);
    const settler = normalizeSettlerAddress(params.settlerAddress);
    const bid = normalizeNonNegativeSafeInt(params.batchId, "batchId");

    return this.runInTransaction(() => {
      const now = new Date().toISOString();
      let withdrawalsApplied = 0;

      for (const w of params.withdrawals) {
        const recipient = normalizeAccountOrAssetAddress(w.recipient, "withdrawal.recipient");
        const asset = normalizeAccountOrAssetAddress(w.asset, "withdrawal.asset");
        const amount = w.amount;
        if (amount <= 0n) {
          throw new CustodyInvariantError(`Withdrawal amount must be > 0`);
        }

        // Debit from trader balance
        this.debitLedgerBalanceInternal(cid, settler, "TRADER", recipient, asset, amount, now);

        // Record withdrawal leaf
        const leafHash = normalizeHex32(w.leafHash, "withdrawal.leafHash");
        const amountStr = normalizeDecimalAmount(amount, "withdrawal.amount", false);
        this.db
          .prepare(
            `INSERT INTO withdrawal_leaves (
               chain_id, settler_address, batch_id, withdrawal_index, leaf_hash,
               recipient, asset_address, amount_wei, status, executed_tx_hash, executed_block
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'UNCLAIMED', NULL, NULL)`
          )
          .run(cid, settler, bid, w.index, leafHash, recipient, asset, amountStr);

        withdrawalsApplied++;
      }

      return { withdrawalsApplied };
    });
  }

  /**
   * Executes the COMPLETE local accounting transition for a FINALIZED batch inside
   * a SINGLE atomic SQLite transaction:
   *   1. Verifies batch is FINALIZED, accounting_applied = 0, and previous batch is applied.
   *   2. Binds & credits all unassigned deposits in (prevBatchCutoffBlock, depositCutoffBlock].
   *   3. Applies all fills (BUY/SELL), protocol fees, and consumed fill nonces.
   *   4. Debits withdrawals and records UNCLAIMED withdrawal leaves.
   *   5. Recomputes the persistent Merkle state root and verifies it equals sub.newStateRoot.
   *   6. Marks accounting_applied = 1 and updates sync_cursor.latest_state_root.
   *
   * Any failure or process crash at any step rolls back the entire batch atomically.
   */
  public applyFinalizedBatchAccounting(params: {
    chainId: number;
    settlerAddress: string;
    batchId: number;
    fills: Array<{
      trader: string;
      side: "BUY" | "SELL";
      baseToken: string;
      quoteToken: string;
      baseAmountFilled: bigint;
      quoteAmountFilled: bigint;
      feeAmount: bigint;
      orderNonce: number | bigint;
    }>;
    withdrawals?: Array<{
      index: number;
      recipient: string;
      asset: string;
      amount: bigint;
      leafHash: string;
    }>;
    feeVault: string;
    skipStateRootCheck?: boolean;
    testCrashHook?: (stage: "AFTER_DEPOSITS" | "AFTER_FILLS" | "AFTER_WITHDRAWALS" | "BEFORE_COMMIT") => void;
  }): ApplyBatchAccountingResult {
    const cid = normalizeChainId(params.chainId);
    const settler = normalizeSettlerAddress(params.settlerAddress);
    const bid = normalizeNonNegativeSafeInt(params.batchId, "batchId");
    if (bid <= 0) {
      throw new CustodyInvariantError(`batchId must be > 0, got ${bid}`);
    }
    const feeVault = normalizeAccountOrAssetAddress(params.feeVault, "feeVault");
    if (feeVault === ethers.ZeroAddress) {
      throw new CustodyInvariantError("feeVault cannot be the zero address");
    }

    return this.runInTransaction(() => {
      const result = this.applyFinalizedBatchAccountingInternal({
        cid,
        settler,
        bid,
        fills: params.fills,
        withdrawals: params.withdrawals ?? [],
        feeVault,
        skipStateRootCheck: params.skipStateRootCheck ?? false,
        testCrashHook: params.testCrashHook
      });
      return result;
    });
  }

  /**
   * Opens an uncommitted SQLite transaction that runs the entire batch accounting
   * transition and stops BEFORE COMMIT so an OS-level SIGKILL test can verify
   * zero partial state survives restart.
   */
  public beginUncommittedBatchAccountingForCrashTest(params: {
    chainId: number;
    settlerAddress: string;
    batchId: number;
    fills: Array<{
      trader: string;
      side: "BUY" | "SELL";
      baseToken: string;
      quoteToken: string;
      baseAmountFilled: bigint;
      quoteAmountFilled: bigint;
      feeAmount: bigint;
      orderNonce: number | bigint;
    }>;
    withdrawals?: Array<{
      index: number;
      recipient: string;
      asset: string;
      amount: bigint;
      leafHash: string;
    }>;
    feeVault: string;
  }): void {
    const cid = normalizeChainId(params.chainId);
    const settler = normalizeSettlerAddress(params.settlerAddress);
    const bid = normalizeNonNegativeSafeInt(params.batchId, "batchId");
    const feeVault = normalizeAccountOrAssetAddress(params.feeVault, "feeVault");
    this.db.exec("BEGIN IMMEDIATE;");
    this.applyFinalizedBatchAccountingInternal({
      cid,
      settler,
      bid,
      fills: params.fills,
      withdrawals: params.withdrawals ?? [],
      feeVault,
      skipStateRootCheck: false
    });
    // Intentionally left uncommitted for SIGKILL crash-recovery testing.
  }

  private applyFinalizedBatchAccountingInternal(params: {
    cid: number;
    settler: string;
    bid: number;
    fills: Array<{
      trader: string;
      side: "BUY" | "SELL";
      baseToken: string;
      quoteToken: string;
      baseAmountFilled: bigint;
      quoteAmountFilled: bigint;
      feeAmount: bigint;
      orderNonce: number | bigint;
    }>;
    withdrawals: Array<{
      index: number;
      recipient: string;
      asset: string;
      amount: bigint;
      leafHash: string;
    }>;
    feeVault: string;
    skipStateRootCheck: boolean;
    testCrashHook?: (stage: "AFTER_DEPOSITS" | "AFTER_FILLS" | "AFTER_WITHDRAWALS" | "BEFORE_COMMIT") => void;
  }): ApplyBatchAccountingResult {
    const { cid, settler, bid, fills, withdrawals, feeVault, skipStateRootCheck, testCrashHook } = params;
    const cfg = this.getProtocolConfig(cid, settler);
    if (!cfg) {
      throw new CustodyInvariantError(`Scope (${cid}, ${settler}) is not initialized`);
    }
    if (cfg.approvedFeeVault && feeVault !== cfg.approvedFeeVault) {
      throw new CustodyInvariantError(
        `Unauthorized feeVault ${feeVault}: protocol approved feeVault is ${cfg.approvedFeeVault}`
      );
    }
    this.assertAddressNotUsedAsTraderInternal(cid, settler, feeVault);

    const subRow = this.db
      .prepare(
        `SELECT lifecycle_state, accounting_applied, prev_batch_cutoff_block, deposit_cutoff_block, new_state_root
         FROM batch_submissions
         WHERE chain_id = ? AND settler_address = ? AND batch_id = ?`
      )
      .get(cid, settler, bid);
    if (!subRow) {
      throw new CustodyInvariantError(`Batch submission #${bid} not found for (${cid}, ${settler})`);
    }
    if (String(subRow.lifecycle_state) !== "FINALIZED") {
      throw new CustodyInvariantError(
        `Cannot apply accounting for batch #${bid} in state ${subRow.lifecycle_state}; must be FINALIZED`
      );
    }
    if (Number(subRow.accounting_applied) === 1) {
      throw new CustodyInvariantError(`Accounting already applied for batch #${bid}`);
    }
    if (bid > 1) {
      const prevRow = this.db
        .prepare(
          `SELECT accounting_applied FROM batch_submissions
           WHERE chain_id = ? AND settler_address = ? AND batch_id = ?`
        )
        .get(cid, settler, bid - 1);
      if (!prevRow || Number(prevRow.accounting_applied) !== 1) {
        throw new CustodyInvariantError(
          `Sequential batch accounting violation: batch #${bid - 1} must be applied before batch #${bid}`
        );
      }
    }

    const now = new Date().toISOString();
    const prevCutoff = Number(subRow.prev_batch_cutoff_block);
    const cutoff = Number(subRow.deposit_cutoff_block);

    // 1. Bind and credit unassigned deposits in (prevCutoff, cutoff]
    const deposits = this.db
      .prepare(
        `SELECT tx_hash, log_index, user_address, asset_address, amount_wei, applied_batch_id
         FROM ingested_deposits
         WHERE chain_id = ? AND settler_address = ?
           AND block_number > ? AND block_number <= ?
         ORDER BY block_number ASC, log_index ASC, tx_hash ASC`
      )
      .all(cid, settler, prevCutoff, cutoff);

    let creditedDepositsCount = 0;
    for (const r of deposits) {
      const existingBatchId = r.applied_batch_id !== null ? Number(r.applied_batch_id) : null;
      if (existingBatchId !== null) {
        throw new CustodyInvariantError(
          `Deposit (${r.tx_hash}:${r.log_index}) already assigned to batch #${existingBatchId}, ` +
          `cannot re-assign to batch #${bid}`
        );
      }
      this.db
        .prepare(
          `UPDATE ingested_deposits
           SET applied_batch_id = ?
           WHERE chain_id = ? AND settler_address = ? AND tx_hash = ? AND log_index = ?`
        )
        .run(bid, cid, settler, String(r.tx_hash), Number(r.log_index));
      this.creditLedgerBalanceInternal(
        cid,
        settler,
        "TRADER",
        String(r.user_address),
        String(r.asset_address),
        BigInt(String(r.amount_wei)),
        now
      );
      creditedDepositsCount++;
    }
    testCrashHook?.("AFTER_DEPOSITS");

    // 2. Apply fills, fees, and consumed nonces
    let fillsApplied = 0;
    let noncesConsumed = 0;
    for (const fill of fills) {
      const trader = normalizeAccountOrAssetAddress(fill.trader, "fill.trader");
      if (trader === feeVault) {
        throw new CustodyInvariantError(
          `System account collision: ${trader} is PROTOCOL_FEE_VAULT and cannot execute TRADER fills`
        );
      }
      const baseToken = normalizeAccountOrAssetAddress(fill.baseToken, "fill.baseToken");
      const quoteToken = normalizeAccountOrAssetAddress(fill.quoteToken, "fill.quoteToken");
      if (fill.baseAmountFilled <= 0n) {
        throw new CustodyInvariantError(`Fill baseAmountFilled must be > 0`);
      }
      if (fill.quoteAmountFilled < 0n || fill.feeAmount < 0n) {
        throw new CustodyInvariantError(`Fill amounts must be >= 0`);
      }
      const nonceBig = BigInt(fill.orderNonce);
      if (this.isNonceConsumed(cid, settler, trader, nonceBig)) {
        throw new CustodyInvariantError(
          `Duplicate nonce: trader ${trader} orderNonce ${nonceBig} already consumed`
        );
      }
      if (fill.side === "BUY") {
        this.debitLedgerBalanceInternal(cid, settler, "TRADER", trader, quoteToken, fill.quoteAmountFilled, now);
        this.creditLedgerBalanceInternal(cid, settler, "TRADER", trader, baseToken, fill.baseAmountFilled, now);
      } else {
        this.debitLedgerBalanceInternal(cid, settler, "TRADER", trader, baseToken, fill.baseAmountFilled, now);
        this.creditLedgerBalanceInternal(cid, settler, "TRADER", trader, quoteToken, fill.quoteAmountFilled, now);
        if (fill.feeAmount > 0n) {
          this.creditLedgerBalanceInternal(cid, settler, "PROTOCOL_FEE_VAULT", feeVault, quoteToken, fill.feeAmount, now);
        }
      }
      this.recordConsumedNonce({
        chainId: cid,
        settlerAddress: settler,
        traderAddress: trader,
        orderNonce: nonceBig,
        batchId: bid
      });
      noncesConsumed++;
      fillsApplied++;
    }
    testCrashHook?.("AFTER_FILLS");

    // 3. Apply withdrawals
    let withdrawalsApplied = 0;
    for (const w of withdrawals) {
      const recipient = normalizeAccountOrAssetAddress(w.recipient, "withdrawal.recipient");
      const asset = normalizeAccountOrAssetAddress(w.asset, "withdrawal.asset");
      if (w.amount <= 0n) {
        throw new CustodyInvariantError(`Withdrawal amount must be > 0`);
      }
      this.debitLedgerBalanceInternal(cid, settler, "TRADER", recipient, asset, w.amount, now);
      const leafHash = normalizeHex32(w.leafHash, "withdrawal.leafHash");
      const amountStr = normalizeDecimalAmount(w.amount, "withdrawal.amount", false);
      this.db
        .prepare(
          `INSERT INTO withdrawal_leaves (
             chain_id, settler_address, batch_id, withdrawal_index, leaf_hash,
             recipient, asset_address, amount_wei, status, executed_tx_hash, executed_block
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'UNCLAIMED', NULL, NULL)`
        )
        .run(cid, settler, bid, w.index, leafHash, recipient, asset, amountStr);
      withdrawalsApplied++;
    }
    testCrashHook?.("AFTER_WITHDRAWALS");

    // 4. Verify persistent state root matches batch commitment
    const computedStateRoot = this.computePersistentStateRoot(cid, settler);
    const expectedRoot = String(subRow.new_state_root).toLowerCase();
    if (!skipStateRootCheck && computedStateRoot.toLowerCase() !== expectedRoot) {
      throw new CustodyInvariantError(
        `Batch #${bid} persistent state root mismatch: expected=${expectedRoot}, computed=${computedStateRoot}`
      );
    }

    // 5. Mark batch accounting applied atomically
    this.db
      .prepare(
        `UPDATE batch_submissions
         SET accounting_applied = 1, updated_at = ?
         WHERE chain_id = ? AND settler_address = ? AND batch_id = ?`
      )
      .run(now, cid, settler, bid);

    this.db
      .prepare(
        `UPDATE sync_cursor
         SET latest_state_root = ?, updated_at = ?
         WHERE chain_id = ? AND settler_address = ?`
      )
      .run(computedStateRoot, now, cid, settler);

    testCrashHook?.("BEFORE_COMMIT");

    return {
      batchId: bid,
      creditedDepositsCount,
      fillsApplied,
      noncesConsumed,
      withdrawalsApplied,
      computedStateRoot
    };
  }

  public isBatchAccountingApplied(
    chainId: number,
    settlerAddress: string,
    batchId: number
  ): boolean {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const bid = normalizeNonNegativeSafeInt(batchId, "batchId");
    const row = this.db
      .prepare(
        `SELECT accounting_applied FROM batch_submissions
         WHERE chain_id = ? AND settler_address = ? AND batch_id = ?`
      )
      .get(cid, settler, bid);
    return row ? Number(row.accounting_applied) === 1 : false;
  }

  /**
   * Queries an authoritative L1 vault balance at a verified finalized block.
   * Verifies that the block exists in `finalized_blocks` with matching blockHash
   * AND that the provider's block at `finalizedBlockNumber` has the exact same hash.
   */
  public async queryFinalizedVaultBalance(params: {
    provider: ethers.Provider;
    chainId: number;
    settlerAddress: string;
    assetAddress: string;
    tokenDecimals: number;
    finalizedBlockNumber: number;
  }): Promise<AuthoritativeVaultBalance> {
    const cid = normalizeChainId(params.chainId);
    const settler = normalizeSettlerAddress(params.settlerAddress);
    const asset = normalizeAccountOrAssetAddress(params.assetAddress, "assetAddress");
    if (!Number.isInteger(params.tokenDecimals) || params.tokenDecimals < 0 || params.tokenDecimals > 36) {
      throw new CustodyInvariantError(`Invalid tokenDecimals: ${params.tokenDecimals}`);
    }
    const bn = normalizeNonNegativeSafeInt(params.finalizedBlockNumber, "finalizedBlockNumber");
    const finBlk = this.getFinalizedBlock(cid, settler, bn);
    if (!finBlk) {
      throw new DepositConflictError(
        `Cannot query vault balance at unfinalized block #${bn}: not found in finalized_blocks`
      );
    }

    const rpcBlk = await params.provider.getBlock(bn);
    if (!rpcBlk || !rpcBlk.hash || rpcBlk.hash.toLowerCase() !== finBlk.blockHash.toLowerCase()) {
      throw new DepositConflictError(
        `RPC block hash mismatch at #${bn}: finalized=${finBlk.blockHash}, rpc=${rpcBlk?.hash ?? "null"}`
      );
    }

    let vaultBalanceWei: bigint;
    if (asset === ethers.ZeroAddress) {
      if (params.tokenDecimals !== 18) {
        throw new CustodyInvariantError(`Native QOR must use 18 decimals, got ${params.tokenDecimals}`);
      }
      vaultBalanceWei = await params.provider.getBalance(settler, bn);
    } else {
      const erc20 = new ethers.Contract(
        asset,
        [
          "function balanceOf(address) view returns (uint256)",
          "function decimals() view returns (uint8)"
        ],
        params.provider
      );
      const onChainDecimals = Number(await erc20.decimals({ blockTag: bn }));
      if (onChainDecimals !== params.tokenDecimals) {
        throw new CustodyInvariantError(
          `Token ${asset} decimals mismatch: expected ${params.tokenDecimals}, on-chain=${onChainDecimals}`
        );
      }
      vaultBalanceWei = BigInt(await erc20.balanceOf(settler, { blockTag: bn }));
    }

    return {
      chainId: cid,
      settlerAddress: settler,
      assetAddress: asset,
      tokenDecimals: params.tokenDecimals,
      vaultBalanceWei,
      atBlockNumber: bn,
      atBlockHash: finBlk.blockHash
    };
  }

  /**
   * Asset-by-asset solvency check.
   *
   * Requires an authoritative finalized block (`atBlockNumber` + `atBlockHash` verified
   * in `finalized_blocks`), explicit `tokenDecimals`, and verified vault address.
   * Enforces:
   *   vaultBalanceWei >= traderLiabilities + feeLiabilities + pendingWithdrawals + sequencerBondWei
   */
  public checkAssetSolvency(params: {
    chainId: number;
    settlerAddress: string;
    vaultAddress?: string;
    assetAddress: string;
    tokenDecimals: number;
    vaultBalanceWei: bigint;
    atBatchId: number;
    atBlockNumber: number;
    atBlockHash: string;
    sequencerBondWei?: bigint;
  }): SolvencyCheckResult {
    const cid = normalizeChainId(params.chainId);
    const settler = normalizeSettlerAddress(params.settlerAddress);
    if (params.vaultAddress) {
      const normalizedVault = normalizeSettlerAddress(params.vaultAddress);
      if (normalizedVault !== settler) {
        throw new CustodyInvariantError(
          `Vault address mismatch: expected settler ${settler}, got ${normalizedVault}`
        );
      }
    }
    const asset = normalizeAccountOrAssetAddress(params.assetAddress, "assetAddress");
    if (!Number.isInteger(params.tokenDecimals) || params.tokenDecimals < 0 || params.tokenDecimals > 36) {
      throw new CustodyInvariantError(`Invalid tokenDecimals: ${params.tokenDecimals}`);
    }
    if (asset === ethers.ZeroAddress && params.tokenDecimals !== 18) {
      throw new CustodyInvariantError(`Native QOR must use 18 decimals, got ${params.tokenDecimals}`);
    }
    const atBlockNumber = normalizeNonNegativeSafeInt(params.atBlockNumber, "atBlockNumber");
    const atBlockHash = normalizeHex32(params.atBlockHash, "atBlockHash");
    const vaultBalance = params.vaultBalanceWei;
    if (vaultBalance < 0n) {
      throw new CustodyInvariantError(`vaultBalanceWei cannot be negative: ${vaultBalance}`);
    }
    const bondWei = params.sequencerBondWei ?? 0n;
    if (bondWei < 0n) {
      throw new CustodyInvariantError(`sequencerBondWei cannot be negative: ${bondWei}`);
    }

    return this.runInTransaction(() => {
      const finBlk = this.getFinalizedBlock(cid, settler, atBlockNumber);
      if (!finBlk || finBlk.blockHash !== atBlockHash) {
        throw new DepositConflictError(
          `Solvency check rejected: block #${atBlockNumber} (${atBlockHash}) is not confirmed in finalized_blocks`
        );
      }
      // Sum TRADER liabilities for this asset in exact BigInt arithmetic (avoids SQLite 64-bit integer overflow)
      const traderRows = this.db
        .prepare(
          `SELECT balance_wei
           FROM ledger_balances
           WHERE chain_id = ? AND settler_address = ? AND account_kind = 'TRADER' AND asset_address = ?`
        )
        .all(cid, settler, asset);
      let traderLiabilities = 0n;
      for (const r of traderRows) {
        const val = BigInt(String(r.balance_wei));
        if (val > 0n) traderLiabilities += val;
      }

      // Sum PROTOCOL_FEE_VAULT liabilities for this asset in exact BigInt arithmetic
      const feeRows = this.db
        .prepare(
          `SELECT balance_wei
           FROM ledger_balances
           WHERE chain_id = ? AND settler_address = ? AND account_kind = 'PROTOCOL_FEE_VAULT' AND asset_address = ?`
        )
        .all(cid, settler, asset);
      let feeLiabilities = 0n;
      for (const r of feeRows) {
        const val = BigInt(String(r.balance_wei));
        if (val > 0n) feeLiabilities += val;
      }

      // Sum UNCLAIMED withdrawal liabilities for this asset in exact BigInt arithmetic
      const withdrawalRows = this.db
        .prepare(
          `SELECT amount_wei
           FROM withdrawal_leaves
           WHERE chain_id = ? AND settler_address = ? AND asset_address = ? AND status = 'UNCLAIMED'`
        )
        .all(cid, settler, asset);
      let pendingWithdrawals = 0n;
      for (const r of withdrawalRows) {
        const val = BigInt(String(r.amount_wei));
        if (val > 0n) pendingWithdrawals += val;
      }

      const totalLiabilities = traderLiabilities + feeLiabilities + pendingWithdrawals + bondWei;
      const passed = vaultBalance >= totalLiabilities;
      const surplus = vaultBalance - totalLiabilities;

      const result: SolvencyCheckResult = {
        chainId: cid,
        settlerAddress: settler,
        assetAddress: asset,
        tokenDecimals: params.tokenDecimals,
        vaultBalanceWei: vaultBalance,
        traderLiabilities,
        feeLiabilities,
        pendingWithdrawals,
        sequencerBondWei: bondWei,
        totalLiabilities,
        surplus,
        passed,
        atBatchId: params.atBatchId,
        atBlockNumber,
        atBlockHash
      };

      // Persist reconciliation snapshot
      const now = new Date().toISOString();
      this.db
        .prepare(
          `INSERT INTO reconciliation_snapshots (
             chain_id, settler_address, at_block_number, at_batch_id, asset_address,
             vault_balance_v, user_liabilities_u, fee_vault_f, pending_withdrawals_w,
             sequencer_bond_b, l1_reported_liability, passed, details, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)`
        )
        .run(
          cid, settler, atBlockNumber, params.atBatchId, asset,
          vaultBalance.toString(), traderLiabilities.toString(), feeLiabilities.toString(),
          pendingWithdrawals.toString(), bondWei.toString(),
          passed ? 1 : 0,
          JSON.stringify({
            surplus: surplus.toString(),
            formula: "V >= U + F + W + B",
            atBlockHash,
            tokenDecimals: params.tokenDecimals,
            vaultAddress: settler
          }),
          now
        );

      return result;
    });
  }

  /**
   * Retrieves all reconciliation snapshots for a given scope, ordered chronologically.
   */
  public getReconciliationSnapshots(
    chainId: number,
    settlerAddress: string
  ): Array<{
    id: number;
    assetAddress: string;
    vaultBalanceV: string;
    userLiabilitiesU: string;
    feeVaultF: string;
    pendingWithdrawalsW: string;
    sequencerBondB: string;
    passed: boolean;
    atBatchId: number;
    atBlockNumber: number;
    createdAt: string;
  }> {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const rows = this.db
      .prepare(
        `SELECT id, asset_address, vault_balance_v, user_liabilities_u, fee_vault_f,
                pending_withdrawals_w, sequencer_bond_b, passed, at_batch_id, at_block_number, created_at
         FROM reconciliation_snapshots
         WHERE chain_id = ? AND settler_address = ?
         ORDER BY id ASC`
      )
      .all(cid, settler);
    return rows.map((r) => ({
      id: Number(r.id),
      assetAddress: String(r.asset_address),
      vaultBalanceV: String(r.vault_balance_v),
      userLiabilitiesU: String(r.user_liabilities_u),
      feeVaultF: String(r.fee_vault_f),
      pendingWithdrawalsW: String(r.pending_withdrawals_w),
      sequencerBondB: String(r.sequencer_bond_b),
      passed: Number(r.passed) === 1,
      atBatchId: Number(r.at_batch_id),
      atBlockNumber: Number(r.at_block_number),
      createdAt: String(r.created_at)
    }));
  }

  /**
   * Computes a deterministic state root from persistent ledger_balances.
   * Matches AccountLedger.computeStateRoot() leaf encoding:
   *   keccak256(abi.encodePacked(accountAddress, assetAddress, balanceWei))
   *
   * Only includes TRADER accounts with balance > 0, sorted deterministically
   * by (accountAddress ASC, assetAddress ASC).
   */
  public computePersistentStateRoot(
    chainId: number,
    settlerAddress: string
  ): string {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const cfg = this.getProtocolConfig(cid, settler);
    if (!cfg) {
      throw new CustodyInvariantError(
        `computePersistentStateRoot: scope (${cid}, ${settler}) is not initialized`
      );
    }
    if (cfg.contractVersion !== "V1_READONLY" && cfg.contractVersion !== "V2_ACTIVE") {
      throw new CustodyInvariantError(
        `computePersistentStateRoot: unsupported contractVersion=${String(cfg.contractVersion)}`
      );
    }

    const rows = this.db
      .prepare(
        `SELECT account_address, asset_address, balance_wei
         FROM ledger_balances
         WHERE chain_id = ? AND settler_address = ?`
      )
      .all(cid, settler);

    const agg = new Map<string, { trader: string; asset: string; balance: bigint }>();
    for (const r of rows) {
      const balance = BigInt(String(r.balance_wei));
      if (balance > 0n) {
        const trader = String(r.account_address).toLowerCase();
        const asset = String(r.asset_address).toLowerCase();
        const k = `${trader}:${asset}`;
        const prev = agg.get(k);
        if (prev) {
          prev.balance += balance;
        } else {
          agg.set(k, { trader, asset, balance });
        }
      }
    }

    const accounts = Array.from(agg.values());
    if (accounts.length === 0) return ethers.ZeroHash;

    // Sort deterministically identically to AccountLedger.getAllAccounts() (uint160 ascending)
    accounts.sort((a, b) => {
      if (a.trader < b.trader) return -1;
      if (a.trader > b.trader) return 1;
      if (a.asset < b.asset) return -1;
      if (a.asset > b.asset) return 1;
      return 0;
    });

    if (cfg.contractVersion === "V1_READONLY") {
      const v1Leaves = accounts.map((acc) =>
        ethers.solidityPackedKeccak256(
          ["address", "address", "uint256"],
          [acc.trader, acc.asset, acc.balance]
        )
      );
      return this.computeMerkleRoot(v1Leaves);
    }

    const leaves = accounts.map((acc) =>
      ethers.solidityPackedKeccak256(
        ["uint8", "string", "address", "address", "uint256"],
        [0x00, "OREVEIL_ACCT_V2", acc.trader, acc.asset, acc.balance]
      )
    );

    const merkleRoot = this.computeDomainSeparatedAccountMerkleRoot(leaves);
    return ethers.solidityPackedKeccak256(
      ["string", "uint256", "bytes32"],
      ["OREVEIL_STATE_ROOT_V2", BigInt(accounts.length), merkleRoot]
    );
  }

  private static readonly WITHDRAWAL_EXECUTED_IFACE = new ethers.Interface([
    "event WithdrawalExecuted(uint256 indexed batchId, uint256 indexed withdrawalIndex, address indexed recipient, address asset, uint256 amount)"
  ]);

  /**
   * Marks an UNCLAIMED withdrawal leaf as EXECUTED ONLY after verifying:
   *  1. `executedBlock` + `executedBlockHash` is confirmed in `finalized_blocks`.
   *  2. Transaction receipt succeeded (`receiptStatus === 1`).
   *  3. Log was emitted by `settlerAddress` with exact `WithdrawalExecuted` signature.
   *  4. Decoded `(batchId, withdrawalIndex, recipient, asset, amount)` strictly
   *     matches the stored UNCLAIMED withdrawal leaf.
   */
  public markWithdrawalExecuted(params: {
    chainId: number;
    settlerAddress: string;
    batchId: number;
    withdrawalIndex: number;
    executedTxHash: string;
    executedBlock: number;
    executedBlockHash: string;
    logIndex: number;
    receiptStatus: number;
    logAddress: string;
    logTopics: readonly string[];
    logData: string;
  }): void {
    const cid = normalizeChainId(params.chainId);
    const settler = normalizeSettlerAddress(params.settlerAddress);
    const bid = normalizeNonNegativeSafeInt(params.batchId, "batchId");
    const wIdx = normalizeNonNegativeSafeInt(params.withdrawalIndex, "withdrawalIndex");
    const txHash = normalizeHex32(params.executedTxHash, "executedTxHash");
    const blockNum = normalizeNonNegativeSafeInt(params.executedBlock, "executedBlock");
    const blockHash = normalizeHex32(params.executedBlockHash, "executedBlockHash");
    const logIdx = normalizeNonNegativeSafeInt(params.logIndex, "logIndex");

    if (params.receiptStatus !== 1) {
      throw new CustodyInvariantError(
        `Cannot mark withdrawal (batch=${bid}, index=${wIdx}) EXECUTED: receipt status=${params.receiptStatus} != 1`
      );
    }
    const logAddr = normalizeSettlerAddress(params.logAddress);
    if (logAddr !== settler) {
      throw new CustodyInvariantError(
        `WithdrawalExecuted log contract mismatch: expected settler=${settler}, got=${logAddr}`
      );
    }

    let parsedLog: ethers.LogDescription | null = null;
    try {
      parsedLog = CustodyStore.WITHDRAWAL_EXECUTED_IFACE.parseLog({
        topics: params.logTopics as string[],
        data: params.logData
      });
    } catch {
      parsedLog = null;
    }
    if (!parsedLog || parsedLog.name !== "WithdrawalExecuted") {
      throw new CustodyInvariantError(
        `Invalid WithdrawalExecuted event log at (${txHash}:${logIdx})`
      );
    }

    const evtBatchId = Number(parsedLog.args.batchId);
    const evtWIdx = Number(parsedLog.args.withdrawalIndex);
    const evtRecipient = normalizeAccountOrAssetAddress(String(parsedLog.args.recipient), "evt.recipient");
    const evtAsset = normalizeAccountOrAssetAddress(String(parsedLog.args.asset), "evt.asset");
    const evtAmount = BigInt(parsedLog.args.amount).toString(10);

    if (evtBatchId !== bid || evtWIdx !== wIdx) {
      throw new CustodyInvariantError(
        `WithdrawalExecuted identity mismatch: expected (batch=${bid}, index=${wIdx}), got (batch=${evtBatchId}, index=${evtWIdx})`
      );
    }

    this.runInTransaction(() => {
      const finBlk = this.getFinalizedBlock(cid, settler, blockNum);
      if (!finBlk || finBlk.blockHash !== blockHash) {
        throw new DepositConflictError(
          `Cannot mark withdrawal (batch=${bid}, index=${wIdx}) EXECUTED: block #${blockNum} (${blockHash}) ` +
          `is not confirmed in finalized_blocks`
        );
      }
      const existing = this.db
        .prepare(
          `SELECT status, recipient, asset_address, amount_wei FROM withdrawal_leaves
           WHERE chain_id = ? AND settler_address = ? AND batch_id = ? AND withdrawal_index = ?`
        )
        .get(cid, settler, bid, wIdx);
      if (!existing) {
        throw new CustodyInvariantError(
          `Withdrawal leaf (batch=${bid}, index=${wIdx}) not found`
        );
      }
      if (String(existing.status) === "EXECUTED") {
        throw new CustodyInvariantError(
          `Withdrawal leaf (batch=${bid}, index=${wIdx}) already EXECUTED`
        );
      }
      if (
        String(existing.recipient) !== evtRecipient ||
        String(existing.asset_address) !== evtAsset ||
        String(existing.amount_wei) !== evtAmount
      ) {
        throw new CustodyInvariantError(
          `WithdrawalExecuted event attributes mismatch stored leaf: ` +
          `stored=(${existing.recipient}, ${existing.asset_address}, ${existing.amount_wei}), ` +
          `event=(${evtRecipient}, ${evtAsset}, ${evtAmount})`
        );
      }
      this.db
        .prepare(
          `UPDATE withdrawal_leaves
           SET status = 'EXECUTED', executed_tx_hash = ?, executed_block = ?
           WHERE chain_id = ? AND settler_address = ? AND batch_id = ? AND withdrawal_index = ?`
        )
        .run(txHash, blockNum, cid, settler, bid, wIdx);
    });
  }

  /**
   * Standard Merkle root computation matching AccountLedger / MerkleTree:
   * commutative pair hashing hash(min(a,b), max(a,b)).
   */
  private computeDomainSeparatedAccountMerkleRoot(leaves: string[]): string {
    if (leaves.length === 0) return ethers.ZeroHash;
    let layer = leaves.map((l) => (l.startsWith("0x") ? l : "0x" + l));
    while (layer.length > 1) {
      const next: string[] = [];
      for (let i = 0; i < layer.length; i += 2) {
        if (i + 1 < layer.length) {
          const a = BigInt(layer[i]);
          const b = BigInt(layer[i + 1]);
          next.push(
            a <= b
              ? ethers.solidityPackedKeccak256(["uint8", "bytes32", "bytes32"], [0x01, layer[i], layer[i + 1]])
              : ethers.solidityPackedKeccak256(["uint8", "bytes32", "bytes32"], [0x01, layer[i + 1], layer[i]])
          );
        } else {
          next.push(layer[i]);
        }
      }
      layer = next;
    }
    return layer[0];
  }

  private computeMerkleRoot(leaves: string[]): string {
    if (leaves.length === 0) return ethers.ZeroHash;
    let layer = leaves.map((l) => (l.startsWith("0x") ? l : "0x" + l));
    while (layer.length > 1) {
      const next: string[] = [];
      for (let i = 0; i < layer.length; i += 2) {
        if (i + 1 < layer.length) {
          const a = BigInt(layer[i]);
          const b = BigInt(layer[i + 1]);
          next.push(
            a < b
              ? ethers.keccak256(ethers.concat([layer[i], layer[i + 1]]))
              : ethers.keccak256(ethers.concat([layer[i + 1], layer[i]]))
          );
        } else {
          next.push(layer[i]);
        }
      }
      layer = next;
    }
    return layer[0];
  }

  /**
   * Internal helper: atomically credit a ledger balance using integer addition.
   * Creates the row if it does not exist.
   */
  private creditLedgerBalanceInternal(
    chainId: number,
    settlerAddress: string,
    accountKind: AccountKind,
    accountAddress: string,
    assetAddress: string,
    amountWei: bigint,
    nowIso: string
  ): void {
    if (amountWei <= 0n) {
      throw new CustodyInvariantError(`Credit amount must be > 0, got ${amountWei}`);
    }

    const existing = this.db
      .prepare(
        `SELECT balance_wei FROM ledger_balances
         WHERE chain_id = ? AND settler_address = ? AND account_kind = ? AND account_address = ? AND asset_address = ?`
      )
      .get(chainId, settlerAddress, accountKind, accountAddress, assetAddress);

    if (existing) {
      const currentBalance = BigInt(String(existing.balance_wei));
      const newBalance = currentBalance + amountWei;
      this.db
        .prepare(
          `UPDATE ledger_balances SET balance_wei = ?, updated_at = ?
           WHERE chain_id = ? AND settler_address = ? AND account_kind = ? AND account_address = ? AND asset_address = ?`
        )
        .run(
          newBalance.toString(),
          nowIso,
          chainId, settlerAddress, accountKind, accountAddress, assetAddress
        );
    } else {
      this.db
        .prepare(
          `INSERT INTO ledger_balances (
             chain_id, settler_address, account_kind, account_address, asset_address, balance_wei, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?)`
        )
        .run(chainId, settlerAddress, accountKind, accountAddress, assetAddress, amountWei.toString(), nowIso);
    }
  }

  /**
   * Internal helper: atomically debit a ledger balance using integer subtraction.
   * Throws CustodyInvariantError if balance is insufficient.
   */
  private debitLedgerBalanceInternal(
    chainId: number,
    settlerAddress: string,
    accountKind: AccountKind,
    accountAddress: string,
    assetAddress: string,
    amountWei: bigint,
    nowIso: string
  ): void {
    if (amountWei < 0n) {
      throw new CustodyInvariantError(`Debit amount must be >= 0, got ${amountWei}`);
    }
    if (amountWei === 0n) return;

    const existing = this.db
      .prepare(
        `SELECT balance_wei FROM ledger_balances
         WHERE chain_id = ? AND settler_address = ? AND account_kind = ? AND account_address = ? AND asset_address = ?`
      )
      .get(chainId, settlerAddress, accountKind, accountAddress, assetAddress);

    const currentBalance = existing ? BigInt(String(existing.balance_wei)) : 0n;
    if (currentBalance < amountWei) {
      throw new CustodyInvariantError(
        `Insufficient ${accountKind} balance for ${accountAddress} asset ${assetAddress}: ` +
        `has ${currentBalance}, needs ${amountWei}`
      );
    }

    const newBalance = currentBalance - amountWei;
    if (existing) {
      this.db
        .prepare(
          `UPDATE ledger_balances SET balance_wei = ?, updated_at = ?
           WHERE chain_id = ? AND settler_address = ? AND account_kind = ? AND account_address = ? AND asset_address = ?`
        )
        .run(
          newBalance.toString(),
          nowIso,
          chainId, settlerAddress, accountKind, accountAddress, assetAddress
        );
    }
  }

  /**
   * Retrieves the persistent balance for a specific account/asset combination.
   * Returns 0n if no row exists.
   */
  public getLedgerBalance(
    chainId: number,
    settlerAddress: string,
    accountKind: AccountKind,
    accountAddress: string,
    assetAddress: string
  ): bigint {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    const account = normalizeAccountOrAssetAddress(accountAddress, "accountAddress");
    const asset = normalizeAccountOrAssetAddress(assetAddress, "assetAddress");
    const row = this.db
      .prepare(
        `SELECT balance_wei FROM ledger_balances
         WHERE chain_id = ? AND settler_address = ? AND account_kind = ? AND account_address = ? AND asset_address = ?`
      )
      .get(cid, settler, accountKind, account, asset);
    return row ? BigInt(String(row.balance_wei)) : 0n;
  }

  /**
   * Returns all UNCLAIMED withdrawal leaves for a specific asset, ordered by batch_id ASC.
   */
  public getUnclaimedWithdrawals(
    chainId: number,
    settlerAddress: string,
    assetAddress?: string
  ): Array<{
    batchId: number;
    withdrawalIndex: number;
    recipient: string;
    assetAddress: string;
    amountWei: string;
    leafHash: string;
  }> {
    const cid = normalizeChainId(chainId);
    const settler = normalizeSettlerAddress(settlerAddress);
    let query = `SELECT batch_id, withdrawal_index, recipient, asset_address, amount_wei, leaf_hash
                 FROM withdrawal_leaves
                 WHERE chain_id = ? AND settler_address = ? AND status = 'UNCLAIMED'`;
    const args: any[] = [cid, settler];
    if (assetAddress) {
      const asset = normalizeAccountOrAssetAddress(assetAddress, "assetAddress");
      query += ` AND asset_address = ?`;
      args.push(asset);
    }
    query += ` ORDER BY batch_id ASC, withdrawal_index ASC`;
    const rows = this.db.prepare(query).all(...args);
    return rows.map((r) => ({
      batchId: Number(r.batch_id),
      withdrawalIndex: Number(r.withdrawal_index),
      recipient: String(r.recipient),
      assetAddress: String(r.asset_address),
      amountWei: String(r.amount_wei),
      leafHash: String(r.leaf_hash)
    }));
  }

  public beginUncommittedDepositTxForCrashTest(params: {
    chainId: number;
    settlerAddress: string;
    block: Omit<FinalizedBlockRecord, "chainId" | "settlerAddress" | "verifiedAt">;
    deposit: DepositRecordInput;
  }): void {
    const cid = normalizeChainId(params.chainId);
    const settler = normalizeSettlerAddress(params.settlerAddress);
    const now = new Date().toISOString();
    this.db.exec("BEGIN IMMEDIATE;");
    this.db
      .prepare(
        `INSERT INTO finalized_blocks (
           chain_id, settler_address, block_number, block_hash, parent_hash, block_timestamp,
           comet_height, comet_block_hash, comet_app_hash, verified_voting_power, total_voting_power, verified_at
         ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, ?)`
      )
      .run(
        cid,
        settler,
        params.block.blockNumber,
        normalizeHex32(params.block.blockHash, "blockHash"),
        normalizeHex32(params.block.parentHash, "parentHash"),
        params.block.blockTimestamp,
        now
      );
    this.db
      .prepare(
        `INSERT INTO ingested_deposits (
           chain_id, settler_address, tx_hash, log_index, block_number, block_hash,
           user_address, asset_address, amount_wei, applied_batch_id, ingested_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`
      )
      .run(
        cid,
        settler,
        normalizeHex32(params.deposit.txHash, "txHash"),
        params.deposit.logIndex,
        params.deposit.blockNumber,
        normalizeHex32(params.deposit.blockHash, "blockHash"),
        normalizeAccountOrAssetAddress(params.deposit.userAddress, "userAddress"),
        normalizeAccountOrAssetAddress(params.deposit.assetAddress, "assetAddress"),
        normalizeDecimalAmount(params.deposit.amountWei, "amountWei", false),
        now
      );
    this.db
      .prepare(
        `UPDATE sync_cursor
         SET last_finalized_block = ?, last_finalized_hash = ?, updated_at = ?
         WHERE chain_id = ? AND settler_address = ?`
      )
      .run(
        params.block.blockNumber,
        normalizeHex32(params.block.blockHash, "blockHash"),
        now,
        cid,
        settler
      );
    // Intentionally leaves SQLite transaction OPEN (uncommitted) for OS SIGKILL testing.
  }
}
