import { ethers } from "ethers";
import * as fs from "fs";
import * as path from "path";
import * as dotenv from "dotenv";
import { DIANA_CHAIN_ID, DEFAULT_DIANA_RPC, DEFAULT_DEPLOYER_EVM, queryEvmWindowStatus, assertScopedEvmWindow } from "./lib/safetyGuards";
import { simulateDeposit, executeDeposit } from "./lib/vaultIngress";
import { OffchainRollupPipeline, DEFAULT_SETTLER_V2_ADDRESS } from "./lib/offchainPipeline";
import { AccountLedger } from "../sequencer/matchingEngine";
import { simulateBatchSettlement, assertBatchReadyForBroadcast } from "./lib/dryRunSimulation";
import { broadcastBatchSettlement } from "./lib/liveBroadcast";
import { WithdrawalTree } from "./lib/withdrawalTreePipeline";
import { executeWithdrawalOnChain } from "./lib/merkleWithdrawalEgress";
import { OreVeilSettler__factory } from "../typechain-types/factories/contracts/OreVeilSettler__factory";

dotenv.config();

export type LifecycleStep = "all" | "deposit" | "settle" | "withdraw";

export interface V2LifecycleOptions {
  provider?: ethers.Provider;
  signer?: ethers.Signer;
  settlerAddress?: string;
  chainId?: number;
  broadcast?: boolean;
  step?: LifecycleStep;
  depositAmountWei?: bigint;
  withdrawalAmountWei?: bigint;
  proofOutPath?: string;
  skipEvmWindowCheck?: boolean;
  dsaKeyPath?: string;
  kemKeyPath?: string;
  silent?: boolean;
}

export interface V2BatchWithdrawalArtifact {
  chainId: number;
  settlerAddress: string;
  batchId: number;
  withdrawalIndex: number;
  recipient: string;
  asset: string;
  amountWei: string;
  withdrawalRoot: string;
  newStateRoot: string;
  dataHash: string;
  leafHash: string;
  merkleProof: string[];
  depositCutoffBlockNumber: number;
  depositCutoffBlockHash: string;
}

export function resolveV2SettlerFromDeployments(deploymentsDir = path.join(process.cwd(), "deployments")): string {
  const envV2 = process.env.OREVEIL_SETTLER_V2_ADDRESS?.trim();
  if (envV2 && ethers.isAddress(envV2)) return ethers.getAddress(envV2);
  const v2Path = path.join(deploymentsDir, "diana-v2.json");
  if (fs.existsSync(v2Path)) {
    const meta = JSON.parse(fs.readFileSync(v2Path, "utf8"));
    if (meta?.contractAddress && ethers.isAddress(meta.contractAddress)) {
      return ethers.getAddress(meta.contractAddress);
    }
  }
  return DEFAULT_SETTLER_V2_ADDRESS;
}

export async function runV2CustodyLifecycle(options: V2LifecycleOptions = {}) {
  const step: LifecycleStep = options.step ?? "all";
  const broadcast = options.broadcast === true;
  const silent = options.silent === true;
  const chainId = options.chainId ?? DIANA_CHAIN_ID;
  const settlerAddress = options.settlerAddress
    ? ethers.getAddress(options.settlerAddress)
    : resolveV2SettlerFromDeployments();
  const depositAmountWei = options.depositAmountWei ?? ethers.parseEther("0.02");
  const withdrawalAmountWei = options.withdrawalAmountWei ?? ethers.parseEther("0.01");
  const proofOutPath =
    options.proofOutPath ?? path.join(process.cwd(), "deployments", "v2-batch1-withdrawal.json");

  if (withdrawalAmountWei > depositAmountWei) {
    throw new Error("withdrawalAmountWei cannot exceed depositAmountWei");
  }

  const log = (msg: string) => {
    if (!silent) console.log(msg);
  };

  const provider =
    options.provider ??
    new ethers.JsonRpcProvider(DEFAULT_DIANA_RPC, undefined, {
      staticNetwork: ethers.Network.from(chainId)
    });

  const settler = OreVeilSettler__factory.connect(settlerAddress, provider);
  const actorAddress = options.signer ? await options.signer.getAddress() : DEFAULT_DEPLOYER_EVM;

  log("================================================================================");
  log("  OREVEIL V2 CUSTODY-BACKED LIFECYCLE RUNNER (WATCHTOWER-VERIFIABLE)");
  log(`  Mode: ${broadcast ? "LIVE BROADCAST" : "DRY-RUN (ZERO MUTATION)"} | Step: ${step}`);
  log(`  Settler: ${settlerAddress} | Chain ID: ${chainId}`);
  log("================================================================================");

  if (broadcast && !options.skipEvmWindowCheck && chainId === DIANA_CHAIN_ID) {
    const { evmToQor } = await import("@qorechain/sdk");
    const win = await queryEvmWindowStatus({ address: evmToQor(actorAddress) });
    assertScopedEvmWindow(win, settlerAddress, 1n);
    log(` [PASS] Scoped EVM window live (${win.remainingBlocks} blocks, ${win.remainingTxs} txs left)`);
  }

  let depositTxHash: string | undefined;
  let settleTxHash: string | undefined;
  let withdrawalTxHash: string | undefined;

  // ---------------------------------------------------------------------------
  // STEP 1: L1 Native Deposit
  // ---------------------------------------------------------------------------
  if (step === "all" || step === "deposit") {
    if (broadcast) {
      if (!options.signer) throw new Error("Signer required for broadcast deposit");
      const depRes = await executeDeposit(ethers.ZeroAddress, depositAmountWei, {
        provider,
        signer: options.signer,
        settlerAddress,
        skipEvmWindowCheck: options.skipEvmWindowCheck
      });
      depositTxHash = depRes.txHash;
      log(` [PASS] Deposit mined: tx=${depRes.txHash}, block=#${depRes.blockNumber}`);
    } else {
      const sim = await simulateDeposit(ethers.ZeroAddress, depositAmountWei, {
        provider,
        signer: options.signer,
        settlerAddress
      });
      if (!sim.success) throw new Error(`Deposit simulation failed: ${sim.error}`);
      log(` [PASS] Deposit staticCall succeeded (est. gas=${sim.simulatedGas})`);
    }
    if (step === "deposit") {
      return { mode: broadcast ? "BROADCAST" : "DRY_RUN", step, depositTxHash };
    }
  }

  // ---------------------------------------------------------------------------
  // STEP 2: Custody-Backed Batch Settlement (L1 depositLog -> FBA -> ML-DSA-87)
  // ---------------------------------------------------------------------------
  let artifact: V2BatchWithdrawalArtifact | undefined;
  if (step === "all" || step === "settle") {
    const latestBatchId = Number(await settler.latestBatchId());
    const prevStateRoot = await settler.latestStateRoot();
    if (latestBatchId !== 0 || prevStateRoot !== ethers.ZeroHash) {
      throw new Error(
        `runV2CustodyLifecycle(settle) expects fresh Batch #1 (latestBatchId=0, latestStateRoot=0x00..00), got batchId=${latestBatchId}`
      );
    }

    const trustedFeeVault = await settler.trustedFeeVault();
    const depositLogLen = Number(await settler.getDepositLogLength());
    const l1Deposits: Array<{ trader: string; asset: string; amount: bigint }> = [];
    let maxDepositBlock = 0;

    for (let i = 0; i < depositLogLen; i++) {
      const entry = await settler.depositLog(i);
      l1Deposits.push({
        trader: ethers.getAddress(entry.user),
        asset: ethers.getAddress(entry.asset),
        amount: BigInt(entry.amount)
      });
      const blkNum = Number(entry.blockNumber);
      if (blkNum > maxDepositBlock) maxDepositBlock = blkNum;
    }

    // In dry-run before any L1 deposit has been mined, model the simulated deposit so Batch #1
    // custody & Watchtower state-root math are exercised end-to-end.
    if (!broadcast && l1Deposits.length === 0) {
      l1Deposits.push({
        trader: actorAddress,
        asset: ethers.ZeroAddress,
        amount: depositAmountWei
      });
    }

    const latestBlockNum = await provider.getBlockNumber();
    // Use latestBlockNum - 1 when strictly above maxDepositBlock so EVM BLOCKHASH(cutoffBlockNum) is non-zero even in same-block staticCalls.
    const cutoffBlockNum =
      latestBlockNum > maxDepositBlock && latestBlockNum > 0
        ? latestBlockNum - 1
        : Math.max(latestBlockNum, maxDepositBlock);
    const cutoffBlock = await provider.getBlock(cutoffBlockNum);
    if (!cutoffBlock?.hash) {
      throw new Error(`Unable to resolve block hash for depositCutoff block #${cutoffBlockNum}`);
    }

    const pipeline = new OffchainRollupPipeline({
      chainId,
      settlerAddress,
      sequencerDsaKeyPath: options.dsaKeyPath,
      sequencerKemKeyPath: options.kemKeyPath,
      initialLedger: new AccountLedger()
    });

    const batchRes = await pipeline.processBatch({
      batchId: 1,
      epochId: 1,
      chainId,
      settlerAddress,
      provider,
      feeVault: trustedFeeVault,
      depositCutoff: { blockNumber: cutoffBlockNum, blockHash: cutoffBlock.hash },
      deposits: l1Deposits,
      baseToken: ethers.ZeroAddress,
      quoteToken: "0x6666666666666666666666666666666666666666",
      orders: [],
      withdrawals: [
        {
          index: 0,
          recipient: actorAddress,
          asset: ethers.ZeroAddress,
          amount: withdrawalAmountWei
        }
      ],
      dryRun: false
    });

    const tree = new WithdrawalTree(
      [
        {
          withdrawalIndex: 0,
          recipient: actorAddress,
          asset: ethers.ZeroAddress,
          amount: withdrawalAmountWei
        }
      ],
      chainId,
      settlerAddress,
      1
    );
    const proof = tree.getProof(0);
    const leafHash = tree.entries[0].leafHash!;

    artifact = {
      chainId,
      settlerAddress,
      batchId: 1,
      withdrawalIndex: 0,
      recipient: actorAddress,
      asset: ethers.ZeroAddress,
      amountWei: withdrawalAmountWei.toString(),
      withdrawalRoot: batchRes.commitmentPayload.withdrawalRoot,
      newStateRoot: batchRes.commitmentPayload.newStateRoot,
      dataHash: batchRes.commitmentPayload.dataHash,
      leafHash,
      merkleProof: proof,
      depositCutoffBlockNumber: cutoffBlockNum,
      depositCutoffBlockHash: cutoffBlock.hash
    };

    if (broadcast) {
      if (!options.signer) throw new Error("Signer required for broadcast settleBatch");
      const sim = await simulateBatchSettlement(batchRes.commitmentPayload, {
        provider,
        settlerAddress,
        callerAddress: actorAddress
      });
      assertBatchReadyForBroadcast(sim);
      const bRes = await broadcastBatchSettlement(batchRes.commitmentPayload, {
        provider,
        signer: options.signer,
        settlerAddress,
        skipEvmWindowCheck: options.skipEvmWindowCheck
      });
      settleTxHash = bRes.txHash;
      fs.mkdirSync(path.dirname(proofOutPath), { recursive: true });
      fs.writeFileSync(proofOutPath, JSON.stringify(artifact, null, 2) + "\n", "utf8");
      log(` [PASS] Batch #1 settled: tx=${bRes.txHash}, block=#${bRes.blockNumber}`);
      log(` [PASS] Saved V2 withdrawal proof artifact -> ${proofOutPath}`);
    } else {
      const sim = await simulateBatchSettlement(batchRes.commitmentPayload, {
        provider,
        settlerAddress,
        callerAddress: actorAddress
      });
      assertBatchReadyForBroadcast(sim);
      log(` [PASS] Batch #1 settleBatch staticCall succeeded (est. gas=${sim.simulatedGasUnits})`);
      log(` [PASS] Custody-backed newStateRoot=${artifact.newStateRoot}, leaf=${leafHash}`);
    }

    if (step === "settle") {
      return { mode: broadcast ? "BROADCAST" : "DRY_RUN", step, settleTxHash, artifact };
    }
  }

  // ---------------------------------------------------------------------------
  // STEP 3: Challenge Window Wait + Trustless V2 Withdrawal
  // ---------------------------------------------------------------------------
  if (step === "all" || step === "withdraw") {
    if (!artifact) {
      if (!fs.existsSync(proofOutPath)) {
        throw new Error(`Withdrawal proof artifact not found at ${proofOutPath}`);
      }
      artifact = JSON.parse(fs.readFileSync(proofOutPath, "utf8")) as V2BatchWithdrawalArtifact;
    }

    if (broadcast) {
      if (!options.signer) throw new Error("Signer required for broadcast executeWithdrawal");
      const challengeWindowSec = Number(await settler.challengeWindow());
      const batchTs = Number(await settler.batchTimestamps(artifact.batchId));
      if (challengeWindowSec > 0 && batchTs > 0) {
        const unlockAt = batchTs + challengeWindowSec;
        for (;;) {
          const blk = await provider.getBlock("latest");
          const nowTs = blk ? Number(blk.timestamp) : Math.floor(Date.now() / 1000);
          if (nowTs >= unlockAt) break;
          const remaining = unlockAt - nowTs;
          log(` [WAIT] Challenge window active (${remaining}s remaining)...`);
          await new Promise((r) => setTimeout(r, Math.min(remaining * 1000, 15_000)));
        }
      }

      const wRes = await executeWithdrawalOnChain(
        {
          batchId: artifact.batchId,
          withdrawalIndex: artifact.withdrawalIndex,
          recipient: artifact.recipient,
          asset: artifact.asset,
          amount: BigInt(artifact.amountWei),
          merkleProof: artifact.merkleProof
        },
        {
          provider,
          signer: options.signer,
          settlerAddress,
          skipEvmWindowCheck: options.skipEvmWindowCheck
        }
      );
      withdrawalTxHash = wRes.txHash;
      log(` [PASS] Withdrawal mined: tx=${wRes.txHash}, block=#${wRes.blockNumber}`);
    } else {
      const tree = new WithdrawalTree(
        [
          {
            withdrawalIndex: artifact.withdrawalIndex,
            recipient: artifact.recipient,
            asset: artifact.asset,
            amount: BigInt(artifact.amountWei)
          }
        ],
        chainId,
        settlerAddress,
        artifact.batchId
      );
      if (!tree.verifyProof(artifact.leafHash, artifact.merkleProof, artifact.withdrawalRoot)) {
        throw new Error("Local V2 withdrawal Merkle proof verification failed");
      }
      log(` [PASS] V2 7-field Merkle withdrawal proof verified locally`);
    }
  }

  return {
    mode: broadcast ? "BROADCAST" : "DRY_RUN",
    step,
    depositTxHash,
    settleTxHash,
    withdrawalTxHash,
    artifact
  };
}

if (require.main === module) {
  const args = process.argv.slice(2);
  const broadcast = args.includes("--broadcast");
  const stepIdx = args.indexOf("--step");
  const step = (stepIdx !== -1 ? args[stepIdx + 1] : "all") as LifecycleStep;
  if (!["all", "deposit", "settle", "withdraw"].includes(step)) {
    console.error(`Invalid --step "${step}". Expected all | deposit | settle | withdraw.`);
    process.exit(1);
  }

  (async () => {
    let signer: ethers.Signer | undefined;
    if (broadcast) {
      const { resolveDeployerSigner } = await import("./lib/liveBroadcast");
      const provider = new ethers.JsonRpcProvider(DEFAULT_DIANA_RPC, undefined, {
        staticNetwork: ethers.Network.from(DIANA_CHAIN_ID)
      });
      signer = resolveDeployerSigner(provider);
    }
    await runV2CustodyLifecycle({ broadcast, step, signer });
  })().catch((err) => {
    console.error("[FAIL] V2 custody lifecycle failed:", err?.message ?? err);
    process.exit(1);
  });
}
