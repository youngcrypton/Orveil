import { ethers } from "ethers";
import * as dotenv from "dotenv";
import {
  prepareBatch3Payload,
  simulateBatch3Settlement,
  executeBatch3Broadcast,
  saveBatch3Withdrawals
} from "./lib/batch3StressPipeline";
import { formatBroadcastSummary } from "./lib/liveBroadcast";
import { DEFAULT_SETTLER_ADDRESS } from "./lib/dryRunSimulation";

dotenv.config();

async function main() {
  const args = process.argv.slice(2);
  const isBroadcast = args.includes("--broadcast");
  const isAutoConfirm = args.includes("--yes") || args.includes("-y");
  const isDryRun = args.includes("--dry-run") || !isBroadcast;

  console.log(`\n============================================================`);
  console.log(` OREVEIL BATCH #3 POST-QUANTUM SETTLEMENT STRESS RUNNER`);
  console.log(` Target Network: QoreChain Diana Testnet (Chain ID: 9800)`);
  console.log(` Settler Vault:  ${DEFAULT_SETTLER_ADDRESS}`);
  console.log(` Mode:           ${isBroadcast ? "LIVE ON-CHAIN BROADCAST" : "METHOD 1: DRY-RUN REHEARSAL"}`);
  console.log(`============================================================\n`);

  console.log("--- Preparing Batch #3 Payload (16-Leaf Dense Merkle Tree) ---");
  const commitment = await prepareBatch3Payload();

  console.log(`[PAYLOAD] Batch ID:        ${commitment.batchId}`);
  console.log(`          Prev State Root: ${commitment.prevStateRoot}`);
  console.log(`          New State Root:  ${commitment.newStateRoot}`);
  console.log(`          Withdrawal Root: ${commitment.withdrawalRoot}`);
  console.log(`          Leaves Count:    ${commitment.withdrawalEntries.length}`);
  console.log(`          Commitment Hash: ${commitment.commitmentHash}`);
  console.log(`          Signature (PQC): ${commitment.signature.substring(0, 26)}... (${(commitment.signature.length - 2) / 2} bytes)\n`);

  console.log("--- Executing Pre-Flight Staticcall Simulation ---");
  const sim = await simulateBatch3Settlement(commitment);
  if (!sim.success) {
    throw new Error(`Batch #3 staticcall simulation failed: ${sim.error}`);
  }

  console.log(`[SIMULATION] Status:        PASSED`);
  console.log(`             Simulated Gas: ${sim.simulatedGas}`);
  console.log(`             Gas Price:     ${ethers.formatUnits(sim.effectiveGasPriceWei, "gwei")} gwei`);
  console.log(`             Est. Fee:      ${sim.estimatedFeeQor} QOR\n`);

  // Persist withdrawal artifact
  const savedPath = saveBatch3Withdrawals(commitment);
  console.log(`[ARTIFACT] Saved 16 withdrawal proofs to: ${savedPath}\n`);

  if (isDryRun && !isBroadcast) {
    console.log(`[SUCCESS] Method 1 (Dry-Run Rehearsal) completed cleanly.`);
    console.log(`To broadcast live on Diana Testnet, re-run with:`);
    console.log(`  npx ts-node scripts/stress-batch3.ts --broadcast --yes\n`);
    return;
  }

  // Method 2: Live On-Chain Broadcast
  console.log("WARNING: Broadcasting Batch #3 to live Diana Testnet via precompile 0x...0a01!");
  const result = await executeBatch3Broadcast(commitment);

  console.log(formatBroadcastSummary(result));
  console.log(`\n[SUCCESS] Batch #3 anchored to Diana Testnet! Latest Batch ID is now ${result.latestBatchIdAfter}.`);
}

main().catch((err) => {
  console.error("Fatal Error in Batch #3 Stress Runner:", err);
  process.exit(1);
});
