// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {IPQCVerifier} from "./interfaces/IPQCVerifier.sol";
import {IPQCStatus} from "./interfaces/IPQCStatus.sol";

/**
 * @title OreVeilSettler
 * @notice Layer 1 settlement vault and post-quantum verification anchor for OreVeil FBA Rollup.
 * Deployed on QoreChain Diana Testnet (chainId: 9800).
 *
 * Stage 3 Implementation:
 * 1. Dual-PQC Sequencer Registration & Bond Management (10.0 QOR required bond).
 * 2. On-chain validation via QoreChain PQC Status Precompile (0x...0a02).
 * 3. KEM Key fingerprint commitment (sequencerKemKeyHash).
 * 4. Two-phase key rotation with 48-hour timelock and KEM fingerprint update.
 * 5. 7-day unbonding and emergency shutdown lifecycle with multi-asset liability gate.
 * 6. Aggregate multi-asset accounting safeguards (fee-on-transfer protection, direct transfer rejection).
 * 7. Monotonic batch commitment via NIST FIPS 204 (ML-DSA-87) EVM precompile (0x...0a01).
 * 8. Trustless, reentrancy-guarded Merkle-proof withdrawals on Layer 1.
 */
contract OreVeilSettler is Ownable, ReentrancyGuard {
    using SafeERC20 for IERC20;

    // MANDATORY: Lowercase hex literals avoid Solidity EIP-55 checksum compiler failure
    address public constant PQC_PRECOMPILE = 0x0000000000000000000000000000000000000a01;
    address public constant PQC_STATUS_PRECOMPILE = 0x0000000000000000000000000000000000000a02;

    // Cryptographic dimensions per NIST FIPS 204 (ML-DSA-87 / Dilithium-5)
    uint256 public constant ML_DSA_87_PUBKEY_LENGTH = 2592;
    uint256 public constant ML_DSA_87_SIGNATURE_LENGTH = 4627;

    // Economic and governance parameters
    uint256 public constant REQUIRED_BOND = 10 ether; // Exactly 10.0 QOR
    uint256 public constant UNBONDING_DELAY = 7 days;  // 604,800 seconds
    uint256 public constant ROTATION_DELAY = 48 hours; // 172,800 seconds
    uint256 public constant DEFAULT_CHALLENGE_WINDOW = 60; // 60 seconds default (configurable pre-registration)
    uint256 public constant DEFAULT_LIVENESS_TIMEOUT = 1 hours; // 3,600 seconds default
    address public constant BURN_ADDRESS = 0x000000000000000000000000000000000000dEaD;

    uint256 public challengeWindow;
    uint256 public livenessTimeout;
    uint256 public lastSequencerActivityTime;

    /// @notice Canonical withdrawal leaf version (Version 2 binds chainId, settlerAddress, batchId, withdrawalIndex, recipient, asset, amount via abi.encode)
    uint256 public constant LEAF_VERSION = 2;

    /// @notice Maximum active non-zero (trader, asset) accounts supported in single-tx state-transition fraud proofs.
    /// Benchmarked on Hardhat EVM: N=200 uses 1,781,004 gas (<6% of 30M); N=256 provides >10x safety margin under 30M EVM & 500M Diana block limits.
    uint32 public constant MAX_CHALLENGEABLE_ACCOUNTS = 256;

    enum SequencerStatus {
        UNREGISTERED,
        ACTIVE,
        UNBONDING,
        UNBONDED,
        HALTED
    }

    /// @notice Lifecycle status of the authorized sequencer
    SequencerStatus public sequencerStatus;

    /// @notice Authorized sequencer caller address on Layer 1
    address public sequencerAddress;

    /// @notice Write-once destination address for sequencer bond refunds
    address public sequencerRefundAddress;

    /// @notice Authorized sequencer post-quantum public key (2,592 bytes ML-DSA-87)
    bytes public sequencerPublicKey;

    /// @notice Cryptographic fingerprint (SHA-256 or keccak256) of registered ML-KEM-1024 public key
    bytes32 public sequencerKemKeyHash;

    /// @notice Locked collateral bond (in native QOR)
    uint256 public sequencerBond;

    /// @notice Timestamp when unbonding or emergency shutdown was initiated
    uint256 public unbondingStartTime;

    /// @notice Final batch ID boundary recorded upon unbonding or emergency shutdown
    uint256 public finalBatchId;

    // --- Key Rotation State ---
    bytes public pendingSequencerPublicKey;
    bytes32 public pendingSequencerKemKeyHash;
    uint256 public rotationScheduledTime;
    bool public rotationPending;

    // --- Governance-Locked Trusted Roles (V2) ---
    address public trustedFeeVault;

    // --- Rollup Batch State ---
    uint256 public latestBatchId;
    bytes32 public latestStateRoot;
    uint256 public lastDepositCutoffBlock;
    mapping(uint256 => bytes32) public batchStateRoots;
    mapping(uint256 => bytes32) public batchWithdrawalRoots;
    mapping(uint256 => bytes32) public batchDataHashes;
    mapping(uint256 => bytes32) public batchPrevStateRoots;
    mapping(uint256 => uint256) public batchTimestamps;
    mapping(uint256 => address) public batchFeeVaults;
    mapping(uint256 => uint64) public batchDepositCutoffBlocks;
    mapping(uint256 => bytes32) public batchDepositCutoffHashes;
    mapping(uint256 => uint32) public batchPostAccountCounts;
    mapping(uint256 => bool) public batchChallenged;
    mapping(bytes32 => bool) public executedWithdrawals;

    // --- On-Chain Authenticated Deposit Log ---
    struct DepositRecord {
        address user;
        address asset;
        uint256 amount;
        uint64 blockNumber;
    }
    DepositRecord[] public depositLog;

    struct AccountLeaf {
        address trader;
        address asset;
        uint256 balance;
    }

    // --- Multi-Asset Accounting & Liability Tracking ---
    uint256 public totalNativeDeposited;
    uint256 public totalNativeWithdrawn;
    uint256 public totalUserLiabilitiesNative;

    mapping(address => uint256) public totalTokenDeposited;
    mapping(address => uint256) public totalTokenWithdrawn;
    mapping(address => uint256) public totalUserLiabilitiesToken;
    uint256 public totalActiveTokenTypes;

    mapping(address => mapping(address => uint256)) public deposits;
    mapping(address => bool) public supportedTokens;

    // --- Events ---
    event SequencerRegistered(
        address indexed sequencer,
        address indexed refundAddress,
        bytes32 kemKeyHash,
        uint256 bondAmount
    );
    event KeyRotationScheduled(
        bytes newPublicKey,
        bytes32 newKemKeyHash,
        uint256 activationTime
    );
    event KeyRotationActivated(
        bytes activePublicKey,
        bytes32 activeKemKeyHash
    );
    event SequencerUnbondingInitiated(
        address indexed sequencer,
        uint256 finalBatchId,
        uint256 unbondingStartTime
    );
    event SequencerBondWithdrawn(
        address indexed recipient,
        uint256 amount
    );
    event EmergencyShutdownTriggered(
        address indexed triggeredBy,
        uint256 finalBatchId,
        uint256 timestamp
    );
    event Deposited(address indexed user, address indexed asset, uint256 amount);
    event BatchSettled(
        uint256 indexed batchId,
        bytes32 prevStateRoot,
        bytes32 newStateRoot,
        bytes32 withdrawalRoot,
        bytes32 dataHash
    );
    event BatchDataPublished(
        uint256 indexed batchId,
        bytes32 indexed dataHash,
        uint256 dataLength
    );
    event WithdrawalExecuted(
        uint256 indexed batchId,
        uint256 indexed withdrawalIndex,
        address indexed recipient,
        address asset,
        uint256 amount
    );
    event TokenSupportUpdated(address indexed token, bool supported);
    event TimingParametersUpdated(uint256 challengeWindow, uint256 livenessTimeout);
    event TrustedFeeVaultUpdated(address indexed feeVault);
    event SequencerHeartbeat(address indexed sequencer, uint256 timestamp);
    event BatchChallenged(uint256 indexed batchId, address indexed challenger, uint8 reasonCode);
    event SequencerSlashed(
        address indexed sequencer,
        address indexed challenger,
        uint256 challengerReward,
        uint256 burnedAmount
    );

    // --- Custom Errors ---
    error InvalidKeyLength();
    error InvalidAddress();
    error InvalidAmount();
    error TokenNotSupported();
    error InvalidBatchId();
    error StateRootMismatch();
    error PrecompileCallFailed();
    error InvalidMLDSASignature();
    error InvalidMerkleProof();
    error WithdrawalAlreadyProcessed();
    error NativeTransferFailed();
    error InsufficientBond();
    error AlreadyRegistered();
    error SequencerNotPQCRegistered();
    error UnsupportedAlgorithm();
    error ProofOfPossessionFailed();
    error PublicKeyMismatch();
    error RefundFailed();
    error UnauthorizedCaller();
    error SequencerNotActive();
    error InvalidKEMKeyHash();
    error RotationAlreadyPending();
    error NoRotationPending();
    error RotationDelayNotMet();
    error NotUnbonding();
    error UnbondingPeriodActive();
    error BondLockedByUserLiabilities();
    error InvalidSequencerStatus();
    error AlreadyHalted();
    error DirectTransfersNotAllowed();
    error SolvencyUnderflow();
    error MalformedDAPayload();
    error UnsupportedDAPayloadVersion();
    error BatchIdMismatch();
    error EmptyWithdrawalRoot();
    error FeeOnTransferTokensUnsupported();
    error ChallengeWindowActive();
    error ChallengeWindowExpired();
    error BatchAlreadyChallenged();
    error BatchNotFound();
    error DAPayloadHashMismatch();
    error NoFraudDetected();
    error LivenessTimeoutNotElapsed();
    error InvalidTimingParameters();
    error ConfigurationLocked();
    error InvalidFeeVault();
    error FeeVaultNotConfigured();
    error FeeVaultMismatch();
    error InvalidDepositCutoff();
    error InvalidPrevStateProof();
    error InvalidDepositSlice();
    error AccountCapacityExceeded();
    error AccountCountMismatch();

    /**
     * @param initialOwner Contract administrator (multisig / governance)
     */
    constructor(address initialOwner) Ownable(initialOwner) {
        if (initialOwner == address(0)) revert InvalidAddress();
        sequencerStatus = SequencerStatus.UNREGISTERED;
        latestBatchId = 0;
        latestStateRoot = bytes32(0);
        challengeWindow = DEFAULT_CHALLENGE_WINDOW;
        livenessTimeout = DEFAULT_LIVENESS_TIMEOUT;
    }

    /**
     * @notice Configures challenge window and liveness timeout prior to sequencer registration.
     */
    function setTimingParameters(
        uint256 newChallengeWindow,
        uint256 newLivenessTimeout
    ) external onlyOwner {
        if (sequencerStatus != SequencerStatus.UNREGISTERED) revert ConfigurationLocked();
        if (newLivenessTimeout < 10) revert InvalidTimingParameters();
        challengeWindow = newChallengeWindow;
        livenessTimeout = newLivenessTimeout;
        emit TimingParametersUpdated(newChallengeWindow, newLivenessTimeout);
    }

    /**
     * @notice Configures the trusted fee vault prior to sequencer registration.
     */
    function setTrustedFeeVault(address newFeeVault) external onlyOwner {
        if (sequencerStatus != SequencerStatus.UNREGISTERED) revert ConfigurationLocked();
        if (newFeeVault == address(0)) revert InvalidFeeVault();
        trustedFeeVault = newFeeVault;
        emit TrustedFeeVaultUpdated(newFeeVault);
    }

    /**
     * @notice Registers the calling sequencer with locked collateral and PQC precompile verification.
     * @param mlDsaPubKey Exactly 2,592 bytes representing the ML-DSA-87 public key
     * @param kemKeyHash 32-byte cryptographic hash of the registered ML-KEM-1024 public key
     * @param refundAddr Write-once destination address for collateral return upon unbonding
     */
    function registerSequencer(
        bytes memory mlDsaPubKey,
        bytes32 kemKeyHash,
        address refundAddr
    ) external payable nonReentrant {
        if (sequencerStatus != SequencerStatus.UNREGISTERED) revert AlreadyRegistered();
        if (trustedFeeVault == address(0)) revert FeeVaultNotConfigured();
        if (refundAddr == address(0)) revert InvalidAddress();
        if (msg.value < REQUIRED_BOND) revert InsufficientBond();
        if (mlDsaPubKey.length != ML_DSA_87_PUBKEY_LENGTH) revert InvalidKeyLength();
        if (kemKeyHash == bytes32(0)) revert InvalidKEMKeyHash();

        // Query QoreChain PQC Status Precompile (0x...0a02)
        (bool success, bytes memory returnData) = PQC_STATUS_PRECOMPILE.staticcall(
            abi.encodeWithSelector(IPQCStatus.pqcKeyStatus.selector, msg.sender)
        );
        if (!success) revert PrecompileCallFailed();

        (
            bool registered,
            uint8 algorithmId,
            bytes memory registeredPubKey,
            bool possessionProven
        ) = abi.decode(returnData, (bool, uint8, bytes, bool));

        if (!registered) revert SequencerNotPQCRegistered();
        if (algorithmId != 1) revert UnsupportedAlgorithm();
        if (!possessionProven) revert ProofOfPossessionFailed();
        if (keccak256(registeredPubKey) != keccak256(mlDsaPubKey)) revert PublicKeyMismatch();

        // Lock state
        sequencerAddress = msg.sender;
        sequencerRefundAddress = refundAddr;
        sequencerPublicKey = mlDsaPubKey;
        sequencerKemKeyHash = kemKeyHash;
        sequencerBond = REQUIRED_BOND;
        sequencerStatus = SequencerStatus.ACTIVE;
        lastSequencerActivityTime = block.timestamp;

        emit SequencerRegistered(msg.sender, refundAddr, kemKeyHash, REQUIRED_BOND);

        // Refund any excess msg.value above the exact 10.0 QOR bond
        uint256 excess = msg.value - REQUIRED_BOND;
        if (excess > 0) {
            (bool refunded, ) = msg.sender.call{value: excess}("");
            if (!refunded) revert RefundFailed();
        }
    }

    /**
     * @notice Initiates a two-phase key rotation for ML-DSA-87 and ML-KEM-1024 keys.
     * Enforces a mandatory 48-hour rotation delay.
     * @param newMLDSAPubKey The candidate ML-DSA-87 public key (2,592 bytes)
     * @param newKemKeyHash The candidate ML-KEM-1024 public key fingerprint
     */
    function scheduleKeyRotation(
        bytes memory newMLDSAPubKey,
        bytes32 newKemKeyHash
    ) external {
        if (msg.sender != sequencerAddress) revert UnauthorizedCaller();
        if (sequencerStatus != SequencerStatus.ACTIVE) revert SequencerNotActive();
        if (newMLDSAPubKey.length != ML_DSA_87_PUBKEY_LENGTH) revert InvalidKeyLength();
        if (newKemKeyHash == bytes32(0)) revert InvalidKEMKeyHash();
        if (rotationPending) revert RotationAlreadyPending();

        // Verify that the candidate key is registered on the PQC status precompile
        (bool success, bytes memory returnData) = PQC_STATUS_PRECOMPILE.staticcall(
            abi.encodeWithSelector(IPQCStatus.pqcKeyStatus.selector, msg.sender)
        );
        if (!success) revert PrecompileCallFailed();

        (
            bool registered,
            uint8 algorithmId,
            bytes memory registeredPubKey,
            bool possessionProven
        ) = abi.decode(returnData, (bool, uint8, bytes, bool));

        if (!registered) revert SequencerNotPQCRegistered();
        if (algorithmId != 1) revert UnsupportedAlgorithm();
        if (!possessionProven) revert ProofOfPossessionFailed();
        if (keccak256(registeredPubKey) != keccak256(newMLDSAPubKey)) revert PublicKeyMismatch();

        pendingSequencerPublicKey = newMLDSAPubKey;
        pendingSequencerKemKeyHash = newKemKeyHash;
        rotationScheduledTime = block.timestamp;
        rotationPending = true;

        emit KeyRotationScheduled(newMLDSAPubKey, newKemKeyHash, block.timestamp + ROTATION_DELAY);
    }

    /**
     * @notice Activates the scheduled key rotation after the 48-hour timelock has elapsed.
     */
    function activateKeyRotation() external {
        if (msg.sender != sequencerAddress) revert UnauthorizedCaller();
        if (!rotationPending) revert NoRotationPending();
        if (block.timestamp < rotationScheduledTime + ROTATION_DELAY) revert RotationDelayNotMet();

        sequencerPublicKey = pendingSequencerPublicKey;
        sequencerKemKeyHash = pendingSequencerKemKeyHash;

        delete pendingSequencerPublicKey;
        delete pendingSequencerKemKeyHash;
        rotationPending = false;

        emit KeyRotationActivated(sequencerPublicKey, sequencerKemKeyHash);
    }

    /**
     * @notice Initiates orderly sequencer unbonding.
     * Freezes batch settlement at current latestBatchId and starts the 7-day quarantine timer.
     */
    function initiateUnbonding() external {
        if (msg.sender != sequencerAddress) revert UnauthorizedCaller();
        if (sequencerStatus != SequencerStatus.ACTIVE) revert SequencerNotActive();

        sequencerStatus = SequencerStatus.UNBONDING;
        unbondingStartTime = block.timestamp;
        finalBatchId = latestBatchId;

        emit SequencerUnbondingInitiated(sequencerAddress, latestBatchId, unbondingStartTime);
    }

    /**
     * @notice Emergency shutdown mechanism triggerable only by contract owner/multisig.
     * Freezes new batch settlement immediately and starts the 7-day bond quarantine timer.
     * Does NOT disable user withdrawals for already-anchored Merkle roots.
     */
    function emergencyShutdown() external onlyOwner {
        if (sequencerStatus == SequencerStatus.HALTED) revert AlreadyHalted();

        sequencerStatus = SequencerStatus.HALTED;
        unbondingStartTime = block.timestamp;
        finalBatchId = latestBatchId;

        emit EmergencyShutdownTriggered(msg.sender, latestBatchId, block.timestamp);
    }

    /**
     * @notice Disburses the 10.0 QOR collateral bond to sequencerRefundAddress.
     * Supported in both normal UNBONDING and emergency HALTED lifecycles after 7 days.
     * Strictly gated by the complete multi-asset user liability check.
     */
    function withdrawBond() external nonReentrant {
        if (msg.sender != sequencerAddress && msg.sender != sequencerRefundAddress) {
            revert UnauthorizedCaller();
        }
        if (
            sequencerStatus != SequencerStatus.UNBONDING &&
            sequencerStatus != SequencerStatus.HALTED
        ) {
            revert InvalidSequencerStatus();
        }
        if (block.timestamp < unbondingStartTime + UNBONDING_DELAY) {
            revert UnbondingPeriodActive();
        }

        // COMPLETE MULTI-ASSET LIABILITY GATE:
        // Bond cannot be withdrawn if any unliquidated user liabilities exist on L1
        if (totalUserLiabilitiesNative > 0 || totalActiveTokenTypes > 0) {
            revert BondLockedByUserLiabilities();
        }

        sequencerStatus = SequencerStatus.UNBONDED;
        uint256 bondToReturn = sequencerBond;
        sequencerBond = 0;

        (bool sent, ) = sequencerRefundAddress.call{value: bondToReturn}("");
        if (!sent) revert NativeTransferFailed();

        emit SequencerBondWithdrawn(sequencerRefundAddress, bondToReturn);
    }

    /**
     * @notice Anchors a completed Frequent Batch Auction rollup epoch to Layer 1.
     * Enforces caller authorization, strict monotonicity, atomic Data Availability publication,
     * and validates ML-DSA-87 signature via native precompile 0x...0a01.
     */
    function settleBatch(
        uint256 batchId,
        bytes32 prevStateRoot,
        bytes32 newStateRoot,
        bytes32 withdrawalRoot,
        bytes calldata daPayload,
        bytes calldata signature
    ) external {
        if (sequencerStatus != SequencerStatus.ACTIVE) revert SequencerNotActive();
        if (msg.sender != sequencerAddress) revert UnauthorizedCaller();
        if (batchId != latestBatchId + 1) revert InvalidBatchId();
        if (latestBatchId > 0) {
            if (batchChallenged[latestBatchId]) revert BatchAlreadyChallenged();
            if (block.timestamp < batchTimestamps[latestBatchId] + challengeWindow) {
                revert ChallengeWindowActive();
            }
        }
        if (prevStateRoot != latestStateRoot) revert StateRootMismatch();
        if (signature.length != ML_DSA_87_SIGNATURE_LENGTH) revert InvalidMLDSASignature();
        if (daPayload.length < 85) revert MalformedDAPayload(); // 83-byte V2 global header + 2-byte withdrawal count

        // Validate V2 DA payload header
        uint8 daVersion = uint8(daPayload[0]);
        if (daVersion != 2) revert UnsupportedDAPayloadVersion();

        uint64 embeddedBatchId = uint64(bytes8(daPayload[1:9]));
        if (embeddedBatchId != batchId) revert BatchIdMismatch();

        address feeVault = address(bytes20(daPayload[17:37]));
        if (feeVault != trustedFeeVault) revert FeeVaultMismatch();

        uint64 depositCutoffBlockNumber = uint64(bytes8(daPayload[37:45]));
        bytes32 depositCutoffBlockHash = bytes32(daPayload[45:77]);
        uint32 postAccountCount = uint32(bytes4(daPayload[77:81]));
        if (depositCutoffBlockNumber >= block.number) revert InvalidDepositCutoff();
        if (latestBatchId > 0 && depositCutoffBlockNumber < lastDepositCutoffBlock) {
            revert InvalidDepositCutoff();
        }
        if (depositCutoffBlockNumber > 0 && depositCutoffBlockHash == bytes32(0)) {
            revert InvalidDepositCutoff();
        }
        if (postAccountCount > MAX_CHALLENGEABLE_ACCOUNTS) revert AccountCapacityExceeded();
        if (newStateRoot == bytes32(0) && postAccountCount != 0) revert AccountCountMismatch();
        if (newStateRoot != bytes32(0) && postAccountCount == 0) revert AccountCountMismatch();

        // 1. Calculate authoritative Data Availability Hash strictly on-chain from published calldata
        bytes32 dataHash = keccak256(daPayload);

        // 2. Construct domain-separated V2 commitment digest bound to DA, feeVault, deposit cutoff, and postAccountCount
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

        // 3. Forward verification to QoreChain native PQC precompile (0x...0a01)
        (bool success, bytes memory returnData) = PQC_PRECOMPILE.staticcall(
            abi.encodeWithSelector(
                IPQCVerifier.pqcVerify.selector,
                sequencerPublicKey,
                signature,
                abi.encodePacked(commitmentHash)
            )
        );

        if (!success || returnData.length != 32) revert PrecompileCallFailed();

        bool isValid = abi.decode(returnData, (bool));
        if (!isValid) revert InvalidMLDSASignature();

        // 4. Commit batch transition
        latestBatchId = batchId;
        latestStateRoot = newStateRoot;
        lastDepositCutoffBlock = depositCutoffBlockNumber;
        batchStateRoots[batchId] = newStateRoot;
        batchWithdrawalRoots[batchId] = withdrawalRoot;
        batchDataHashes[batchId] = dataHash;
        batchPrevStateRoots[batchId] = prevStateRoot;
        batchTimestamps[batchId] = block.timestamp;
        batchFeeVaults[batchId] = feeVault;
        batchDepositCutoffBlocks[batchId] = depositCutoffBlockNumber;
        batchDepositCutoffHashes[batchId] = depositCutoffBlockHash;
        batchPostAccountCounts[batchId] = postAccountCount;
        lastSequencerActivityTime = block.timestamp;

        emit BatchSettled(batchId, prevStateRoot, newStateRoot, withdrawalRoot, dataHash);
        emit BatchDataPublished(batchId, dataHash, daPayload.length);
    }

    /**
     * @notice Returns the total number of authenticated L1 deposits recorded in depositLog.
     */
    function getDepositLogLength() external view returns (uint256) {
        return depositLog.length;
    }

    /**
     * @notice Updates sequencer liveness timestamp during idle epochs.
     */
    function sequencerHeartbeat() external {
        if (msg.sender != sequencerAddress) revert UnauthorizedCaller();
        if (sequencerStatus != SequencerStatus.ACTIVE) revert SequencerNotActive();
        lastSequencerActivityTime = block.timestamp;
        emit SequencerHeartbeat(msg.sender, block.timestamp);
    }

    /**
     * @notice Permissionlessly halts an offline sequencer after livenessTimeout elapses.
     */
    function haltOfflineSequencer() external {
        if (sequencerStatus != SequencerStatus.ACTIVE) revert SequencerNotActive();
        if (block.timestamp <= lastSequencerActivityTime + livenessTimeout) {
            revert LivenessTimeoutNotElapsed();
        }

        sequencerStatus = SequencerStatus.HALTED;
        unbondingStartTime = block.timestamp;
        finalBatchId = latestBatchId;

        emit EmergencyShutdownTriggered(msg.sender, latestBatchId, block.timestamp);
    }

    /**
     * @notice Verifies deterministic fraud against a settled batch's DA payload within challengeWindow.
     * Reason codes:
     *   1 = Malformed Version 1 DA binary payload
     *   2 = Market conservation / arithmetic violation
     *   3 = Intra-batch duplicate (trader, orderNonce)
     *   4 = Withdrawal Merkle root mismatch against DA withdrawals
     *   5 = Cross-batch fill nonce replay against priorBatchId
     */
    function challengeBatch(
        uint256 batchId,
        bytes calldata daPayload,
        uint256 priorBatchId,
        bytes calldata priorDaPayload
    ) external nonReentrant {
        _validateChallengePreconditions(batchId, daPayload);

        uint8 reasonCode = _detectDAFraud(batchId, daPayload, priorBatchId, priorDaPayload);
        if (reasonCode == 0) revert NoFraudDetected();

        _finalizeSuccessfulChallenge(batchId, reasonCode);
    }

    /**
     * @notice Permissionlessly verifies and challenges invalid account-state transitions or
     * unbacked withdrawals against the authenticated on-chain depositLog and prevStateRoot.
     *
     * Fraud reason codes:
     *   6 = Invalid account-state transition (newStateRoot mismatch, deposit/fee error, or trade balance underflow)
     *   7 = Unbacked withdrawal (withdrawal amount exceeds post-batch account balance)
     */
    function challengeStateTransition(
        uint256 batchId,
        bytes calldata daPayload,
        AccountLeaf[] calldata prevAccounts,
        uint256 startDepositIdx,
        uint256 endDepositIdx
    ) external nonReentrant {
        _validateChallengePreconditions(batchId, daPayload);

        // 1. Authenticate prevAccounts as the exact sorted non-zero state behind batchPrevStateRoots[batchId]
        if (batchId == 1 && prevAccounts.length != 0) revert InvalidPrevStateProof();
        if (batchId > 1 && prevAccounts.length != batchPostAccountCounts[batchId - 1]) {
            revert InvalidPrevStateProof();
        }
        for (uint256 i = 0; i < prevAccounts.length; i++) {
            if (prevAccounts[i].balance == 0) revert InvalidPrevStateProof();
            if (i > 0) {
                if (!_isStrictlyOrdered(prevAccounts[i - 1].trader, prevAccounts[i - 1].asset, prevAccounts[i].trader, prevAccounts[i].asset)) {
                    revert InvalidPrevStateProof();
                }
            }
        }
        if (_computeAccountStateRoot(prevAccounts) != batchPrevStateRoots[batchId]) {
            revert InvalidPrevStateProof();
        }

        // 2. Authenticate [startDepositIdx, endDepositIdx) as the exact depositLog slice in (prevCutoff, cutoff]
        uint64 prevCutoff = batchId > 1 ? batchDepositCutoffBlocks[batchId - 1] : 0;
        uint64 cutoff = batchDepositCutoffBlocks[batchId];
        if (startDepositIdx > endDepositIdx || endDepositIdx > depositLog.length) {
            revert InvalidDepositSlice();
        }
        if (startDepositIdx > 0 && depositLog[startDepositIdx - 1].blockNumber > prevCutoff) {
            revert InvalidDepositSlice();
        }
        if (startDepositIdx < endDepositIdx && depositLog[startDepositIdx].blockNumber <= prevCutoff) {
            revert InvalidDepositSlice();
        }
        if (endDepositIdx > startDepositIdx && depositLog[endDepositIdx - 1].blockNumber > cutoff) {
            revert InvalidDepositSlice();
        }
        if (endDepositIdx < depositLog.length && depositLog[endDepositIdx].blockNumber <= cutoff) {
            revert InvalidDepositSlice();
        }

        uint8 reasonCode = _detectStateTransitionFraud(
            batchId,
            daPayload,
            prevAccounts,
            startDepositIdx,
            endDepositIdx
        );
        if (reasonCode == 0) revert NoFraudDetected();

        _finalizeSuccessfulChallenge(batchId, reasonCode);
    }

    function _validateChallengePreconditions(uint256 batchId, bytes calldata daPayload) internal view {
        if (batchId == 0 || batchTimestamps[batchId] == 0) revert BatchNotFound();
        if (batchId != latestBatchId) revert InvalidBatchId();
        if (batchChallenged[batchId]) revert BatchAlreadyChallenged();
        if (block.timestamp >= batchTimestamps[batchId] + challengeWindow) {
            revert ChallengeWindowExpired();
        }
        if (keccak256(daPayload) != batchDataHashes[batchId]) revert DAPayloadHashMismatch();
    }

    function _finalizeSuccessfulChallenge(uint256 batchId, uint8 reasonCode) internal {
        batchChallenged[batchId] = true;
        latestBatchId = batchId - 1;
        latestStateRoot = batchPrevStateRoots[batchId];
        lastDepositCutoffBlock = batchId > 1 ? batchDepositCutoffBlocks[batchId - 1] : 0;
        if (sequencerStatus != SequencerStatus.HALTED) {
            sequencerStatus = SequencerStatus.HALTED;
            unbondingStartTime = block.timestamp;
            finalBatchId = latestBatchId;
        }

        uint256 totalBond = sequencerBond;
        sequencerBond = 0;
        uint256 reward = totalBond / 2;
        uint256 burned = totalBond - reward;

        emit BatchChallenged(batchId, msg.sender, reasonCode);
        emit SequencerSlashed(sequencerAddress, msg.sender, reward, burned);

        if (reward > 0) {
            (bool sentReward, ) = msg.sender.call{value: reward}("");
            if (!sentReward) revert NativeTransferFailed();
        }
        if (burned > 0) {
            (bool sentBurn, ) = BURN_ADDRESS.call{value: burned}("");
            if (!sentBurn) revert NativeTransferFailed();
        }
    }

    function _isStrictlyOrdered(
        address traderA,
        address assetA,
        address traderB,
        address assetB
    ) internal pure returns (bool) {
        if (uint160(traderA) < uint160(traderB)) return true;
        if (uint160(traderA) > uint160(traderB)) return false;
        return uint160(assetA) < uint160(assetB);
    }

    function _computeAccountStateRoot(AccountLeaf[] memory accounts) internal pure returns (bytes32) {
        if (accounts.length == 0) return bytes32(0);
        bytes32[] memory layer = new bytes32[](accounts.length);
        for (uint256 i = 0; i < accounts.length; i++) {
            layer[i] = keccak256(
                abi.encodePacked(
                    uint8(0x00),
                    "OREVEIL_ACCT_V2",
                    accounts[i].trader,
                    accounts[i].asset,
                    accounts[i].balance
                )
            );
        }
        uint256 n = accounts.length;
        while (n > 1) {
            uint256 nextLen = (n + 1) / 2;
            for (uint256 i = 0; i < nextLen; i++) {
                uint256 leftIdx = i * 2;
                uint256 rightIdx = leftIdx + 1;
                if (rightIdx < n) {
                    bytes32 a = layer[leftIdx];
                    bytes32 b = layer[rightIdx];
                    layer[i] = a <= b
                        ? keccak256(abi.encodePacked(uint8(0x01), a, b))
                        : keccak256(abi.encodePacked(uint8(0x01), b, a));
                } else {
                    layer[i] = layer[leftIdx];
                }
            }
            n = nextLen;
        }
        return keccak256(abi.encodePacked("OREVEIL_STATE_ROOT_V2", accounts.length, layer[0]));
    }

    function _detectStateTransitionFraud(
        uint256 batchId,
        bytes calldata daPayload,
        AccountLeaf[] calldata prevAccounts,
        uint256 startDepositIdx,
        uint256 endDepositIdx
    ) internal view returns (uint8) {
        if (daPayload.length < 85 || uint8(daPayload[0]) != 2) return 6;
        uint16 marketCount = uint16(bytes2(daPayload[81:83]));
        uint256 scanOffset = 83;
        uint256 totalFills = 0;
        for (uint256 m = 0; m < marketCount; m++) {
            if (scanOffset + 74 > daPayload.length) return 6;
            uint16 fillCount = uint16(bytes2(daPayload[scanOffset + 72:scanOffset + 74]));
            scanOffset += 74;
            uint256 fillsBytes = uint256(fillCount) * 93;
            if (scanOffset + fillsBytes > daPayload.length) return 6;
            scanOffset += fillsBytes;
            totalFills += fillCount;
        }
        if (scanOffset + 2 > daPayload.length) return 6;
        uint16 withdrawalCount = uint16(bytes2(daPayload[scanOffset:scanOffset + 2]));
        if (scanOffset + 2 + uint256(withdrawalCount) * 58 != daPayload.length) return 6;

        // Upper bound on touched accounts = prev + deposits + 3*fills + withdrawals
        uint256 depositSliceLen = endDepositIdx - startDepositIdx;
        uint256 maxEntries = prevAccounts.length + depositSliceLen + (totalFills * 3) + withdrawalCount;
        AccountLeaf[] memory state = new AccountLeaf[](maxEntries);
        uint256 stateLen = prevAccounts.length;
        for (uint256 i = 0; i < stateLen; i++) {
            state[i] = AccountLeaf({
                trader: prevAccounts[i].trader,
                asset: prevAccounts[i].asset,
                balance: prevAccounts[i].balance
            });
        }

        // Step A: Apply authenticated L1 deposits in (prevCutoff, cutoff]
        for (uint256 d = startDepositIdx; d < endDepositIdx; d++) {
            DepositRecord storage rec = depositLog[d];
            stateLen = _creditLeaf(state, stateLen, rec.user, rec.asset, rec.amount);
        }

        // Step B: Apply DA fills & trustedFeeVault fee credits
        uint256 offset = 83;
        for (uint256 m = 0; m < marketCount; m++) {
            address baseToken = address(bytes20(daPayload[offset:offset + 20]));
            address quoteToken = address(bytes20(daPayload[offset + 20:offset + 40]));
            uint128 clearingPrice = uint128(bytes16(daPayload[offset + 40:offset + 56]));
            uint16 fillCount = uint16(bytes2(daPayload[offset + 72:offset + 74]));
            offset += 74;
            if (fillCount > 0 && (clearingPrice == 0 || baseToken == quoteToken)) return 6;
            for (uint256 f = 0; f < fillCount; f++) {
                address trader = address(bytes20(daPayload[offset + 8:offset + 28]));
                uint8 side = uint8(daPayload[offset + 44]);
                uint128 baseFilled = uint128(bytes16(daPayload[offset + 45:offset + 61]));
                uint128 quoteFilled = uint128(bytes16(daPayload[offset + 61:offset + 77]));
                uint128 feeAmt = uint128(bytes16(daPayload[offset + 77:offset + 93]));
                offset += 93;
                if (side > 1) return 6;
                if (side == 0) {
                    if (feeAmt != 0) return 6;
                    if (!_debitLeaf(state, stateLen, trader, quoteToken, uint256(quoteFilled))) return 6;
                    stateLen = _creditLeaf(state, stateLen, trader, baseToken, uint256(baseFilled));
                } else {
                    if (!_debitLeaf(state, stateLen, trader, baseToken, uint256(baseFilled))) return 6;
                    stateLen = _creditLeaf(state, stateLen, trader, quoteToken, uint256(quoteFilled));
                    if (feeAmt > 0) {
                        stateLen = _creditLeaf(state, stateLen, trustedFeeVault, quoteToken, uint256(feeAmt));
                    }
                }
            }
        }

        // Step C: Apply DA withdrawals & enforce balance backing
        offset += 2;
        for (uint256 w = 0; w < withdrawalCount; w++) {
            address rec = address(bytes20(daPayload[offset + 2:offset + 22]));
            address asset = address(bytes20(daPayload[offset + 22:offset + 42]));
            uint128 amt = uint128(bytes16(daPayload[offset + 42:offset + 58]));
            offset += 58;
            if (!_debitLeaf(state, stateLen, rec, asset, uint256(amt))) return 7;
        }

        // Step D: Filter non-zero balances, sort ascending by (trader, asset), and check state root
        uint256 nonZeroCount = 0;
        for (uint256 i = 0; i < stateLen; i++) {
            if (state[i].balance > 0) nonZeroCount++;
        }
        AccountLeaf[] memory postAccounts = new AccountLeaf[](nonZeroCount);
        uint256 pIdx = 0;
        for (uint256 i = 0; i < stateLen; i++) {
            if (state[i].balance > 0) {
                postAccounts[pIdx++] = state[i];
            }
        }
        for (uint256 i = 1; i < nonZeroCount; i++) {
            AccountLeaf memory key = postAccounts[i];
            uint256 j = i;
            while (j > 0 && !_isStrictlyOrdered(postAccounts[j - 1].trader, postAccounts[j - 1].asset, key.trader, key.asset)) {
                postAccounts[j] = postAccounts[j - 1];
                j--;
            }
            postAccounts[j] = key;
        }
        if (
            nonZeroCount != batchPostAccountCounts[batchId] ||
            _computeAccountStateRoot(postAccounts) != batchStateRoots[batchId]
        ) {
            return 6;
        }
        return 0;
    }

    function _creditLeaf(
        AccountLeaf[] memory state,
        uint256 stateLen,
        address trader,
        address asset,
        uint256 amount
    ) internal pure returns (uint256) {
        if (amount == 0) return stateLen;
        for (uint256 i = 0; i < stateLen; i++) {
            if (state[i].trader == trader && state[i].asset == asset) {
                state[i].balance += amount;
                return stateLen;
            }
        }
        state[stateLen] = AccountLeaf({trader: trader, asset: asset, balance: amount});
        return stateLen + 1;
    }

    function _debitLeaf(
        AccountLeaf[] memory state,
        uint256 stateLen,
        address trader,
        address asset,
        uint256 amount
    ) internal pure returns (bool) {
        if (amount == 0) return true;
        for (uint256 i = 0; i < stateLen; i++) {
            if (state[i].trader == trader && state[i].asset == asset) {
                if (state[i].balance < amount) return false;
                state[i].balance -= amount;
                return true;
            }
        }
        return false;
    }

    struct FillIdentity {
        address trader;
        uint64 orderNonce;
    }

    function _detectDAFraud(
        uint256 batchId,
        bytes calldata daPayload,
        uint256 priorBatchId,
        bytes calldata priorDaPayload
    ) internal view returns (uint8) {
        if (daPayload.length < 85) return 1;
        if (uint8(daPayload[0]) != 2) return 1;
        if (uint64(bytes8(daPayload[1:9])) != batchId) return 1;
        if (address(bytes20(daPayload[17:37])) != trustedFeeVault) return 1;

        uint16 marketCount = uint16(bytes2(daPayload[81:83]));
        uint256 offset = 83;

        // First pass: validate structure and count total fills (V2: 93-byte fill record)
        uint256 totalFills = 0;
        uint256 scanOffset = offset;
        for (uint256 m = 0; m < marketCount; m++) {
            if (scanOffset + 74 > daPayload.length) return 1;
            uint16 fillCount = uint16(bytes2(daPayload[scanOffset + 72:scanOffset + 74]));
            scanOffset += 74;
            uint256 fillsBytes = uint256(fillCount) * 93;
            if (scanOffset + fillsBytes > daPayload.length) return 1;
            scanOffset += fillsBytes;
            totalFills += fillCount;
        }
        if (scanOffset + 2 > daPayload.length) return 1;
        uint16 withdrawalCount = uint16(bytes2(daPayload[scanOffset:scanOffset + 2]));
        uint256 expectedEnd = scanOffset + 2 + uint256(withdrawalCount) * 58;
        if (expectedEnd != daPayload.length) return 1;

        // Second pass: check market conservation & collect fill identities
        FillIdentity[] memory seenFills = new FillIdentity[](totalFills);
        uint256 seenIdx = 0;

        for (uint256 m = 0; m < marketCount; m++) {
            address baseToken = address(bytes20(daPayload[offset:offset + 20]));
            address quoteToken = address(bytes20(daPayload[offset + 20:offset + 40]));
            uint128 clearingPrice = uint128(bytes16(daPayload[offset + 40:offset + 56]));
            uint128 totalVolume = uint128(bytes16(daPayload[offset + 56:offset + 72]));
            uint16 fillCount = uint16(bytes2(daPayload[offset + 72:offset + 74]));
            offset += 74;

            if (fillCount > 0 && (clearingPrice == 0 || baseToken == quoteToken)) return 2;

            uint256 buyerBaseSum = 0;
            uint256 sellerBaseSum = 0;
            uint256 buyerQuoteSum = 0;
            uint256 sellerGrossQuoteSum = 0;

            for (uint256 f = 0; f < fillCount; f++) {
                uint64 orderNonce = uint64(bytes8(daPayload[offset:offset + 8]));
                address trader = address(bytes20(daPayload[offset + 8:offset + 28]));
                uint8 side = uint8(daPayload[offset + 44]);
                uint128 baseFilled = uint128(bytes16(daPayload[offset + 45:offset + 61]));
                uint128 quoteFilled = uint128(bytes16(daPayload[offset + 61:offset + 77]));
                uint128 feeAmt = uint128(bytes16(daPayload[offset + 77:offset + 93]));
                offset += 93;

                if (side > 1) return 1;
                if (side == 0) {
                    if (feeAmt != 0) return 2;
                    buyerBaseSum += baseFilled;
                    buyerQuoteSum += quoteFilled;
                } else {
                    sellerBaseSum += baseFilled;
                    sellerGrossQuoteSum += uint256(quoteFilled) + uint256(feeAmt);
                }

                for (uint256 k = 0; k < seenIdx; k++) {
                    if (seenFills[k].trader == trader && seenFills[k].orderNonce == orderNonce) {
                        return 3;
                    }
                }
                seenFills[seenIdx++] = FillIdentity({trader: trader, orderNonce: orderNonce});
            }

            if (
                buyerBaseSum != sellerBaseSum ||
                buyerBaseSum != uint256(totalVolume) ||
                buyerQuoteSum != sellerGrossQuoteSum
            ) {
                return 2;
            }
        }

        // Third pass: verify withdrawal Merkle root against batchWithdrawalRoots[batchId]
        offset += 2; // skip withdrawalCount (already validated)
        bytes32 computedWithdrawalRoot = _computeWithdrawalRootFromDA(
            batchId,
            daPayload,
            offset,
            withdrawalCount
        );
        if (computedWithdrawalRoot != batchWithdrawalRoots[batchId]) return 4;

        // Fourth pass: optional cross-batch fill nonce replay check
        if (priorBatchId > 0 && priorBatchId < batchId && seenIdx > 0) {
            if (
                batchDataHashes[priorBatchId] != bytes32(0) &&
                !batchChallenged[priorBatchId] &&
                keccak256(priorDaPayload) == batchDataHashes[priorBatchId]
            ) {
                if (_hasReplayedFill(priorDaPayload, seenFills)) {
                    return 5;
                }
            }
        }

        return 0;
    }

    function _computeWithdrawalRootFromDA(
        uint256 batchId,
        bytes calldata daPayload,
        uint256 offset,
        uint16 withdrawalCount
    ) internal view returns (bytes32) {
        if (withdrawalCount == 0) return bytes32(0);
        bytes32[] memory layer = new bytes32[](withdrawalCount);
        for (uint256 i = 0; i < withdrawalCount; i++) {
            uint16 wIndex = uint16(bytes2(daPayload[offset:offset + 2]));
            address rec = address(bytes20(daPayload[offset + 2:offset + 22]));
            address asset = address(bytes20(daPayload[offset + 22:offset + 42]));
            uint128 amt = uint128(bytes16(daPayload[offset + 42:offset + 58]));
            offset += 58;

            layer[i] = keccak256(
                abi.encode(
                    block.chainid,
                    address(this),
                    batchId,
                    uint256(wIndex),
                    rec,
                    asset,
                    uint256(amt)
                )
            );
        }

        uint256 n = withdrawalCount;
        while (n > 1) {
            uint256 nextLen = (n + 1) / 2;
            for (uint256 i = 0; i < nextLen; i++) {
                uint256 leftIdx = i * 2;
                uint256 rightIdx = leftIdx + 1;
                if (rightIdx < n) {
                    bytes32 a = layer[leftIdx];
                    bytes32 b = layer[rightIdx];
                    layer[i] = a <= b
                        ? keccak256(abi.encodePacked(a, b))
                        : keccak256(abi.encodePacked(b, a));
                } else {
                    layer[i] = layer[leftIdx];
                }
            }
            n = nextLen;
        }
        return layer[0];
    }

    function _hasReplayedFill(
        bytes calldata priorDaPayload,
        FillIdentity[] memory currentFills
    ) internal pure returns (bool) {
        if (priorDaPayload.length < 85 || uint8(priorDaPayload[0]) != 2) return false;
        uint16 marketCount = uint16(bytes2(priorDaPayload[81:83]));
        uint256 offset = 83;
        for (uint256 m = 0; m < marketCount; m++) {
            if (offset + 74 > priorDaPayload.length) return false;
            uint16 fillCount = uint16(bytes2(priorDaPayload[offset + 72:offset + 74]));
            offset += 74;
            if (offset + uint256(fillCount) * 93 > priorDaPayload.length) return false;
            for (uint256 f = 0; f < fillCount; f++) {
                uint64 priorNonce = uint64(bytes8(priorDaPayload[offset:offset + 8]));
                address priorTrader = address(bytes20(priorDaPayload[offset + 8:offset + 28]));
                offset += 93;
                for (uint256 k = 0; k < currentFills.length; k++) {
                    if (
                        currentFills[k].trader == priorTrader &&
                        currentFills[k].orderNonce == priorNonce
                    ) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * @notice Deposit native QOR (represented as address(0)) into the rollup escrow.
     */
    function depositNative() external payable nonReentrant {
        if (msg.value == 0) revert InvalidAmount();
        deposits[msg.sender][address(0)] += msg.value;
        depositLog.push(DepositRecord({
            user: msg.sender,
            asset: address(0),
            amount: msg.value,
            blockNumber: uint64(block.number)
        }));

        // Aggregate accounting update
        totalNativeDeposited += msg.value;
        totalUserLiabilitiesNative += msg.value;

        emit Deposited(msg.sender, address(0), msg.value);
    }

    /**
     * @notice Deposit supported ERC-20 tokens into the rollup escrow with fee-on-transfer protection.
     * @param token Address of the ERC-20 token contract
     * @param amount Token amount to deposit
     */
    function depositERC20(address token, uint256 amount) external nonReentrant {
        if (token == address(0)) revert InvalidAddress();
        if (amount == 0) revert InvalidAmount();
        if (!supportedTokens[token]) revert TokenNotSupported();

        uint256 balanceBefore = IERC20(token).balanceOf(address(this));
        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
        uint256 actualReceived = IERC20(token).balanceOf(address(this)) - balanceBefore;
        if (actualReceived != amount) revert FeeOnTransferTokensUnsupported();

        // Aggregate accounting update
        if (totalUserLiabilitiesToken[token] == 0) {
            totalActiveTokenTypes++;
        }
        deposits[msg.sender][token] += actualReceived;
        depositLog.push(DepositRecord({
            user: msg.sender,
            asset: token,
            amount: actualReceived,
            blockNumber: uint64(block.number)
        }));
        totalTokenDeposited[token] += actualReceived;
        totalUserLiabilitiesToken[token] += actualReceived;

        emit Deposited(msg.sender, token, actualReceived);
    }

    /**
     * @notice Disburses escrowed funds to user via trustless Merkle proof on Layer 1.
     */
    function executeWithdrawal(
        uint256 batchId,
        uint256 withdrawalIndex,
        address recipient,
        address asset,
        uint256 amount,
        bytes32[] calldata merkleProof
    ) external nonReentrant {
        if (batchId == 0 || batchId > latestBatchId) revert InvalidBatchId();
        if (batchChallenged[batchId]) revert BatchAlreadyChallenged();
        if (block.timestamp < batchTimestamps[batchId] + challengeWindow) {
            revert ChallengeWindowActive();
        }
        if (recipient == address(0)) revert InvalidAddress();
        if (amount == 0) revert InvalidAmount();

        bytes32 withdrawalRoot = batchWithdrawalRoots[batchId];
        if (withdrawalRoot == bytes32(0)) revert EmptyWithdrawalRoot();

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

        if (executedWithdrawals[leaf]) revert WithdrawalAlreadyProcessed();
        if (!MerkleProof.verify(merkleProof, withdrawalRoot, leaf)) revert InvalidMerkleProof();

        // Checks-Effects-Interactions: state update strictly precedes transfer
        executedWithdrawals[leaf] = true;

        // Reconcile aggregate liabilities
        if (asset == address(0)) {
            if (totalUserLiabilitiesNative < amount) revert SolvencyUnderflow();
            totalNativeWithdrawn += amount;
            totalUserLiabilitiesNative -= amount;
        } else {
            if (totalUserLiabilitiesToken[asset] < amount) revert SolvencyUnderflow();
            totalTokenWithdrawn[asset] += amount;
            totalUserLiabilitiesToken[asset] -= amount;
            if (totalUserLiabilitiesToken[asset] == 0) {
                totalActiveTokenTypes--;
            }
        }

        emit WithdrawalExecuted(batchId, withdrawalIndex, recipient, asset, amount);

        if (asset == address(0)) {
            (bool sent, ) = recipient.call{value: amount}("");
            if (!sent) revert NativeTransferFailed();
        } else {
            IERC20(asset).safeTransfer(recipient, amount);
        }
    }

    /**
     * @notice Admin function to whitelist or remove an ERC-20 token for escrow.
     */
    function setSupportedToken(address token, bool supported) external onlyOwner {
        if (token == address(0)) revert InvalidAddress();
        supportedTokens[token] = supported;
        emit TokenSupportUpdated(token, supported);
    }

    /**
     * @notice Explicitly reject unprompted direct native transfers to protect aggregate accounting.
     */
    receive() external payable {
        revert DirectTransfersNotAllowed();
    }
}
