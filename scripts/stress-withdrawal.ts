import { ethers } from "ethers";
import * as dotenv from "dotenv";
import {
  simulateWithdrawalEgress,
  executeWithdrawalStressGauntlet,
  formatWithdrawalStressSummary,
  loadBatch3WithdrawalEntry
} from "./lib/multiWithdrawalStress";
import { DEFAULT_SETTLER_ADDRESS } from "./lib/dryRunSimulation";

dotenv.config();

async function main() {
  const args = process.argv.slice(2);
  const isBroadcast = args.includes("--broadcast");
  const isAutoConfirm = args.includes("--yes") || args.includes("-y");
  const isDryRun = args.includes("--dry-run") || !isBroadcast;

  console.log(`\n============================================================`);
  console.log(` OREVEIL MULTI-LEAF MERKLE WITHDRAWAL EGRESS STRESS RUNNER`);
  console.log(` Target Network: QoreChain Diana Testnet (Chain ID: 9800)`);
  console.log(` Settler Vault:  ${DEFAULT_SETTLER_ADDRESS}`);
  console.log(` Target Batch:   Batch #3 (16-Leaf Merkle Tree)`);
  console.log(` Mode:           ${isBroadcast ? "LIVE ON-CHAIN BROADCAST" : "METHOD 1: DRY-RUN REHEARSAL"}`);
  console.log(`============================================================\n`);

  const entry = loadBatch3WithdrawalEntry(0);
  console.log(`[ENTRY #0] Recipient: ${entry.recipient}`);
  console.log(`           Amount:    ${ethers.formatEther(entry.amount)} QOR`);
  console.log(`           Leaf Hash: ${entry.leafHash}`);
  console.log(`           Proof:     ${entry.proof.length} elements\n`);

  console.log("--- Executing Method 1: Dry-Run Withdrawal Simulation ---");
  const sim = await simulateWithdrawalEgress(3, 0);

  if (!sim.success) {
    throw new Error(`Dry-run withdrawal simulation failed: ${sim.error}`);
  }

  console.log(`[SIMULATION] Status:        PASSED`);
  console.log(`             Simulated Gas: ${sim.simulatedGas}`);
  console.log(`             Gas Price:     ${ethers.formatUnits(sim.effectiveGasPriceWei, "gwei")} gwei`);
  console.log(`             Est. Fee:      ${sim.estimatedFeeQor} QOR\n`);

  if (isDryRun && !isBroadcast) {
    console.log(`[SUCCESS] Method 1 (Dry-Run Rehearsal) completed cleanly.`);
    console.log(`To broadcast live on Diana Testnet and run the attack gauntlet, re-run with:`);
    console.log(`  npx ts-node scripts/stress-withdrawal.ts --broadcast --yes\n`);
    return;
  }

  // Live Broadcast & Attack Gauntlet
  console.log("WARNING: You are about to execute a live 10.0 QOR withdrawal egress and live attack gauntlet on Diana Testnet!");
  const result = await executeWithdrawalStressGauntlet(3, 0);

  console.log(formatWithdrawalStressSummary(result));
  console.log(`\n[SUCCESS] Withdrawal egress and live attack gauntlet completed on Diana Testnet!`);
}

main().catch((err) => {
  console.error("Fatal Error in Withdrawal Stress Runner:", err);
  process.exit(1);
});
