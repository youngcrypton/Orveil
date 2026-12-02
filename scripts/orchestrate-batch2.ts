import * as readline from "readline";
import * as dotenv from "dotenv";
import { ethers } from "ethers";
import {
  orchestrateMultiBatch,
  openScopedEvmWindowLive,
  waitForChallengeWindowOnDiana,
  renderOrchestratorChecklist,
  DEFAULT_MAX_GAS_PRICE_WEI,
  ApprovalGateKind,
  ApprovalDecision
} from "./lib/batch2Orchestrator";
import {
  DIANA_CHAIN_ID,
  DEFAULT_DIANA_RPC,
  DEFAULT_DIANA_REST,
  DEFAULT_SETTLE_BATCH_GAS_LIMIT,
  estimateCompliantGasPrice
} from "./lib/safetyGuards";
import { resolveDeployerSigner } from "./lib/liveBroadcast";
import { executeDeposit } from "./lib/vaultIngress";
import { OreVeilSettler__factory } from "../typechain-types/factories/contracts/OreVeilSettler__factory";

dotenv.config();

async function promptInteractiveApproval(
  gate: ApprovalGateKind,
  preview: Record<string, any>,
  digest: string
): Promise<ApprovalDecision> {
  console.log("\n================================================================================");
  console.log(`  HUMAN APPROVAL GATE: ${gate}`);
  console.log("================================================================================");
  console.log(JSON.stringify(preview, null, 2));
  console.log(`Approval Digest: ${digest}`);
  console.log("--------------------------------------------------------------------------------");

  if (!process.stdin.isTTY) {
    return {
      approved: false,
      reason: "Non-interactive terminal: explicit interactive human approval required."
    };
  }

  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
  });

  const answer = await new Promise<string>((resolve) => {
    rl.question(`Type "APPROVE" to authorize ${gate} (anything else cancels): `, (ans) => {
      rl.close();
      resolve(ans.trim());
    });
  });

  if (answer !== "APPROVE") {
    return {
      approved: false,
      reason: `Operator declined ${gate} (entered "${answer || "empty"}").`
    };
  }
  return {
    approved: true,
    approvedDigest: digest
  };
}

async function main() {
  const argv = process.argv.slice(2);
  const checkOnly = argv.includes("--check-only");
  const prepare = argv.includes("--prepare");
  const resume = argv.includes("--resume");
  const batch2Only = argv.includes("--batch-2-only");
  const mode = checkOnly
    ? "check-only"
    : prepare
      ? "prepare"
      : resume
        ? "resume"
        : "full";

  const provider = new ethers.JsonRpcProvider(DEFAULT_DIANA_RPC, undefined, {
    staticNetwork: ethers.Network.from(DIANA_CHAIN_ID)
  });

  const settlerAddress =
    process.env.OREVEIL_SETTLER_V2_ADDRESS?.trim() ||
    "0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0";

  const report = await orchestrateMultiBatch({
    mode,
    ...(batch2Only ? { targetBatchIds: [2] } : {}),
    provider,
    settlerAddress,
    approvalGate: promptInteractiveApproval,
    openWindowFn: async (params) =>
      openScopedEvmWindowLive({
        ...params,
        provider,
        restUrl: DEFAULT_DIANA_REST
      }),
    waitForChallengeWindowFn: async (remainingSeconds, prevBatchId) => {
      console.log(
        `Waiting for Batch ${prevBatchId} challenge window on Diana (~${remainingSeconds}s remaining)...`
      );
      await waitForChallengeWindowOnDiana({
        provider,
        settlerAddress,
        prevBatchId
      });
    },
    submitDepositFn: async ({ settlerAddress: depSettler, amountWei }) => {
      const signer = resolveDeployerSigner(provider);
      const res = await executeDeposit(ethers.ZeroAddress, amountWei, {
        provider,
        signer,
        settlerAddress: depSettler
      });
      if (res.status !== "SUCCESS") {
        throw new Error(res.error ?? "Deposit transaction failed");
      }
      return { txHash: res.txHash };
    },
    submitSettlementFn: async ({
      batchId,
      prevStateRoot,
      newStateRoot,
      withdrawalRoot,
      daPayloadHex,
      signatureHex,
      gasPriceWei
    }) => {
      const signer = resolveDeployerSigner(provider);
      const settler = OreVeilSettler__factory.connect(settlerAddress, signer);
      const compliantGas =
        gasPriceWei ??
        (await estimateCompliantGasPrice(provider, { restUrl: DEFAULT_DIANA_REST }))
          .effectiveGasPriceWei;
      if (compliantGas > DEFAULT_MAX_GAS_PRICE_WEI) {
        throw new Error(
          `Gas price ${compliantGas} exceeds max ceiling ${DEFAULT_MAX_GAS_PRICE_WEI}`
        );
      }
      const tx = await settler.settleBatch(
        BigInt(batchId),
        prevStateRoot,
        newStateRoot,
        withdrawalRoot,
        daPayloadHex,
        signatureHex,
        {
          gasPrice: compliantGas,
          gasLimit: DEFAULT_SETTLE_BATCH_GAS_LIMIT
        }
      );
      await tx.wait();
      return { txHash: tx.hash };
    }
  });

  console.log("");
  console.log(renderOrchestratorChecklist(report.stages, report.targetBatchIds));
  console.log("");
  if (report.watchtower) {
    console.log(
      `Watchtower: status=${report.watchtower.status}, cursor=${report.watchtower.syncedBlock}, tip=${report.watchtower.dianaTip}, lag=${report.watchtower.remainingLag}, latestProtocolActivity=${report.watchtower.latestVerifiedProtocolActivityBlock ?? "n/a"}, onchainBatchId=${report.watchtower.onchainLatestBatchId ?? "n/a"}, wtBatchId=${report.watchtower.watchtowerIndexedBatchId ?? "n/a"}, pid=${report.watchtower.workerPid ?? "none"}`
    );
  }
  if (report.blockerCode) {
    console.log(`Blocker: [${report.blockerCode}] ${report.blockerMessage ?? ""}`);
  }
  console.log(`Overall Status: ${report.overallStatus}`);
  console.log(`Next Required Action: ${report.nextRequiredAction}`);

  if (report.overallStatus === "FAILED") {
    process.exitCode = 1;
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error("Batch 2 Orchestrator error:", err?.message ?? err);
    process.exit(1);
  });
}
