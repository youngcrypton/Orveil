import { ethers } from "hardhat";
import * as path from "path";
import {
  EXPECTED_V2_CHALLENGE_WINDOW,
  EXPECTED_V2_LIVENESS_TIMEOUT
} from "./lib/deploymentGuards";
import {
  loadV2DeploymentAddress,
  prepareConfigureSettlerV2
} from "./lib/v2AdminActions";

/**
 * Configures trustedFeeVault and explicit V2 timing parameters (600s / 3600s) on OreVeilSettler V2
 * BEFORE registerSequencer() is called.
 * Defaults strictly to DRY-RUN mode; requires --broadcast to send any transaction.
 */
async function main() {
  const broadcast =
    process.argv.includes("--broadcast") ||
    process.env.OREVEIL_BROADCAST?.trim().toLowerCase() === "true";
  const feeVaultAddress = process.env.OREVEIL_FEE_VAULT?.trim();
  if (!feeVaultAddress) {
    throw new Error(
      "Missing OREVEIL_FEE_VAULT environment variable. Provide the intended fee vault address explicitly."
    );
  }

  // Contract constructor defaults challengeWindow to 60s; V2 deployment explicitly sets 600s / 3600s pre-registration.
  const challengeWindow = process.env.OREVEIL_CHALLENGE_WINDOW?.trim()
    ? BigInt(process.env.OREVEIL_CHALLENGE_WINDOW.trim())
    : EXPECTED_V2_CHALLENGE_WINDOW;
  const livenessTimeout = process.env.OREVEIL_LIVENESS_TIMEOUT?.trim()
    ? BigInt(process.env.OREVEIL_LIVENESS_TIMEOUT.trim())
    : EXPECTED_V2_LIVENESS_TIMEOUT;

  const [signer] = await ethers.getSigners();
  if (!signer) {
    throw new Error("No signer available. Check DEPLOYER_PRIVATE_KEY in .env");
  }

  const deploymentsDir = path.join(__dirname, "..", "deployments");
  const contractAddress =
    process.env.OREVEIL_SETTLER_V2_ADDRESS?.trim() ||
    loadV2DeploymentAddress(deploymentsDir);

  const plan = await prepareConfigureSettlerV2({
    provider: ethers.provider,
    contractAddress,
    callerAddress: signer.address,
    feeVaultAddress,
    challengeWindow,
    livenessTimeout,
    broadcast
  });

  console.log(`Mode:             ${plan.mode}`);
  console.log(`Contract:         ${plan.contractAddress}`);
  console.log(`Caller (Owner):   ${plan.callerAddress}`);
  console.log(`Target FeeVault:  ${ethers.getAddress(feeVaultAddress)}`);
  for (const c of plan.checks) console.log(`  [OK] ${c}`);

  if (!broadcast) {
    console.log("\nDRY-RUN COMPLETE. No transaction signed or broadcast. Set OREVEIL_BROADCAST=true to execute.");
    return;
  }

  const settler = await ethers.getContractAt("OreVeilSettler", plan.contractAddress, signer);

  if (challengeWindow !== undefined && livenessTimeout !== undefined) {
    const [curCW, curLT] = await Promise.all([
      settler.challengeWindow() as Promise<bigint>,
      settler.livenessTimeout() as Promise<bigint>
    ]);
    if (curCW === challengeWindow && curLT === livenessTimeout) {
      console.log(`setTimingParameters skipped: already (${curCW}s, ${curLT}s).`);
    } else {
      const timingTx = await settler.setTimingParameters(challengeWindow, livenessTimeout, {
        gasPrice: plan.gasPriceWei
      });
      console.log(`setTimingParameters tx: ${timingTx.hash}`);
      const timingReceipt = await timingTx.wait();
      if (!timingReceipt || timingReceipt.status !== 1) {
        throw new Error(`setTimingParameters failed or reverted: ${timingTx.hash}`);
      }
      console.log(`setTimingParameters confirmed in block ${timingReceipt.blockNumber} (gasUsed: ${timingReceipt.gasUsed})`);
    }
  }

  const vaultTx = await settler.setTrustedFeeVault(ethers.getAddress(feeVaultAddress), {
    gasPrice: plan.gasPriceWei
  });
  console.log(`setTrustedFeeVault tx: ${vaultTx.hash}`);
  const vaultReceipt = await vaultTx.wait();
  if (!vaultReceipt || vaultReceipt.status !== 1) {
    throw new Error(`setTrustedFeeVault failed or reverted: ${vaultTx.hash}`);
  }
  console.log(`setTrustedFeeVault confirmed in block ${vaultReceipt.blockNumber} (gasUsed: ${vaultReceipt.gasUsed})`);
  console.log("Configuration completed on-chain.");
}

main().catch((err) => {
  console.error("Configuration failed:", err);
  process.exitCode = 1;
});
