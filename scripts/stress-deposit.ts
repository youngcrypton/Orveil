import { ethers } from "ethers";
import * as dotenv from "dotenv";
import {
  executeMultiDepositStress,
  formatMultiDepositSummary,
  DEFAULT_STRESS_DEPOSIT_AMOUNTS
} from "./lib/multiDepositStress";
import { simulateDeposit } from "./lib/vaultIngress";
import { DEFAULT_SETTLER_ADDRESS, DEFAULT_DIANA_RPC } from "./lib/dryRunSimulation";

dotenv.config();

async function main() {
  const args = process.argv.slice(2);
  const isBroadcast = args.includes("--broadcast");
  const isAutoConfirm = args.includes("--yes") || args.includes("-y");
  const isDryRun = args.includes("--dry-run") || !isBroadcast;

  console.log(`\n============================================================`);
  console.log(` OREVEIL MULTI-DEPOSIT STRESS CLI RUNNER`);
  console.log(` Target Network: QoreChain Diana Testnet (Chain ID: 9800)`);
  console.log(` Settler Vault:  ${DEFAULT_SETTLER_ADDRESS}`);
  console.log(` Mode:           ${isBroadcast ? "LIVE ON-CHAIN BROADCAST" : "METHOD 1: DRY-RUN REHEARSAL"}`);
  console.log(`============================================================\n`);

  if (isDryRun && !isBroadcast) {
    console.log("--- Executing Method 1: Dry-Run Multi-Deposit Rehearsal via EVM Staticcalls ---");
    let totalSimulated = 0n;

    for (let i = 0; i < DEFAULT_STRESS_DEPOSIT_AMOUNTS.length; i++) {
      const amt = DEFAULT_STRESS_DEPOSIT_AMOUNTS[i];
      const rep = await simulateDeposit(ethers.ZeroAddress, amt);
      if (!rep.success) {
        throw new Error(`Dry-run deposit ${i + 1} simulation failed: ${rep.error}`);
      }
      totalSimulated += amt;
      console.log(`[DRY-RUN] Deposit ${i + 1}: ${ethers.formatEther(amt)} QOR | Simulated Gas: ${rep.simulatedGas} | Est Fee: ${rep.estimatedFeeQor} QOR`);
    }

    console.log(`\n[SUCCESS] Rehearsal verified for all ${DEFAULT_STRESS_DEPOSIT_AMOUNTS.length} deposits totaling ${ethers.formatEther(totalSimulated)} QOR.`);
    console.log(`To broadcast live on Diana Testnet, re-run with:`);
    console.log(`  npx ts-node scripts/stress-deposit.ts --broadcast --yes\n`);
    return;
  }

  // Live Broadcast Mode
  console.log(`WARNING: You are about to broadcast ${DEFAULT_STRESS_DEPOSIT_AMOUNTS.length} live transactions totaling 150.5 QOR to Diana Testnet!`);
  const report = await executeMultiDepositStress();

  console.log(formatMultiDepositSummary(report));
  console.log(`\n[SUCCESS] All ${report.depositCount} deposits mined and verified on Diana Testnet!`);
}

main().catch((err) => {
  console.error("Fatal Error in Multi-Deposit Stress Runner:", err);
  process.exit(1);
});
