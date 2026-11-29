import { ethers } from "hardhat";
import * as fs from "fs";
import * as path from "path";
import { evmToQor } from "@qorechain/sdk";
import { runPreflightCheck, formatPreflightReport } from "./lib/preflightCheck";
import { queryEvmWindowStatus } from "./lib/safetyGuards";
import {
  APPROVED_DEPLOYER_ADDRESS,
  assertApprovedDeployer,
  assertNoExistingV2Deployment,
  writeV2DeploymentArtifact,
  V2DeploymentArtifact
} from "./lib/deploymentGuards";

async function main() {
  const dryRun = process.env.OREVEIL_DRY_RUN === "true";
  console.log("============================================================");
  console.log(`  OreVeil: Diana Testnet Settlement Vault Deployment (V2) [${dryRun ? "DRY_RUN" : "BROADCAST"}]`);
  console.log("============================================================\n");

  // 0. Duplicate V2 Deployment Guard (never overwrite deployments/diana-v2.json or touch V1 diana.json)
  const deploymentsDir = path.join(__dirname, "..", "deployments");
  assertNoExistingV2Deployment(deploymentsDir);

  // 1. Verify Network (Diana 9800) and Approved Deployer Signer BEFORE preflight or any signing
  const network = await ethers.provider.getNetwork();
  console.log(`Target Network Chain ID: ${network.chainId.toString()}`);
  if (network.chainId !== 9800n) {
    throw new Error(`Invalid network: expected chainId 9800, got ${network.chainId}`);
  }

  const [deployer] = await ethers.getSigners();
  if (!deployer) {
    throw new Error("No deployer signer available. Please check DEPLOYER_PRIVATE_KEY in .env");
  }
  const approvedDeployer =
    process.env.OREVEIL_APPROVED_DEPLOYER?.trim() || APPROVED_DEPLOYER_ADDRESS;
  const deployerAddress = assertApprovedDeployer(deployer.address, approvedDeployer);
  console.log(`Approved Deployer Verified:  ${deployerAddress}`);

  // 2. Comprehensive Pre-flight Audit & Cryptographic Parity Check against actual signer
  console.log("Executing comprehensive pre-flight verification...");
  const preflightReport = await runPreflightCheck({
    chainId: 9800,
    deployerAddress,
    minBalanceQor: ethers.parseEther("5.0")
  });
  console.log("\n" + formatPreflightReport(preflightReport) + "\n");

  if (preflightReport.status !== "PASSED") {
    throw new Error(
      `Deployment aborted: Pre-flight audit FAILED. Resolve reported issues before deploying to Diana.`
    );
  }

  // 3. Diana EVM Authorization Window Audit for actual signer
  console.log("Auditing Diana EVM authorization window status on Cosmos consensus...");
  const windowReport = await queryEvmWindowStatus({ address: evmToQor(deployerAddress) });
  console.log(`Deployer EVM Authorization Window: [${windowReport.statusText}]\n`);
  if (!windowReport.live) {
    throw new Error(
      `Deployment aborted: Deployer EVM authorization window on Diana is ${windowReport.statusText}. ` +
      `Reopen the authorization window via scripts/reopen-evm-window.ts --broadcast before broadcasting transactions.`
    );
  }

  const balanceWei = await ethers.provider.getBalance(deployerAddress);
  const balanceQor = ethers.formatEther(balanceWei);
  console.log(`Deployer Address (EVM Hex):  ${deployerAddress}`);
  console.log(`Deployer Balance:            ${balanceQor} QOR (${balanceWei.toString()} wei)\n`);

  if (balanceWei < ethers.parseEther("1.0")) {
    throw new Error(
      `Insufficient QOR balance: deployer has ${balanceQor} QOR. Please claim testnet QOR from https://dashboard.qorechain.io/faucet`
    );
  }

  // 2. Ensure deployments directory exists (Deployer only; sequencer keys stay strictly separate)
  if (!fs.existsSync(deploymentsDir)) {
    fs.mkdirSync(deploymentsDir, { recursive: true });
  }

  // 3. Gas Price Floor Assertion
  const feeData = await ethers.provider.getFeeData();
  const minFloor = 110_000_000_000n; // 0.11 uqor
  const gasPrice = feeData.gasPrice && feeData.gasPrice > minFloor
    ? (feeData.gasPrice * 120n) / 100n
    : minFloor;
  console.log(`Calculated Gas Price:        ${gasPrice.toString()} wei (${ethers.formatUnits(gasPrice, "gwei")} gwei)`);

  // 4. Deploy OreVeilSettler (V2: single-arg constructor + optional timing configuration)
  if (dryRun) {
    console.log("DRY-RUN MODE (OREVEIL_DRY_RUN=true): Skipping deployment broadcast.");
    console.log(`  Constructor arg (_owner): ${deployerAddress}`);
    console.log(`  Gas Limit: 5,000,000 | Gas Price: ${ethers.formatUnits(gasPrice, "gwei")} gwei`);
    return;
  }

  console.log("Broadcasting deployment transaction to QoreChain Diana Testnet...");
  const OreVeilSettlerFactory = await ethers.getContractFactory("OreVeilSettler");
  const settler = await OreVeilSettlerFactory.deploy(deployerAddress, {
    gasPrice,
    gasLimit: 5_000_000
  });

  const deployTx = settler.deploymentTransaction();
  const txHash = deployTx ? deployTx.hash : "";
  console.log(`Deployment Tx Broadcast:     ${txHash}`);
  console.log("Waiting for block confirmation on Diana Testnet...\n");

  await settler.waitForDeployment();
  const contractAddress = await settler.getAddress();
  const receipt = deployTx ? await deployTx.wait() : null;

  console.log("------------------------------------------------------------");
  console.log("  SUCCESS! OreVeilSettler Mined on QoreChain Diana Testnet");
  console.log("------------------------------------------------------------");
  console.log(`Contract Address:            ${contractAddress}`);
  console.log(`Deployment Tx Hash:          ${txHash}`);
  console.log(`Block Height:                ${receipt?.blockNumber ?? "N/A"}`);
  console.log(`Gas Used:                    ${receipt?.gasUsed?.toString() ?? "N/A"}`);
  console.log(`Block Explorer:              https://explore.qore.network/tx/${txHash}\n`);

  // 5. Persist V2 Deployment Artifacts atomically (never overwrite existing V2 or historical V1 deployments/diana.json)
  const deploymentArtifact: V2DeploymentArtifact = {
    protocolVersion: "V2",
    network: "diana",
    chainId: 9800,
    contractAddress,
    deploymentTxHash: txHash,
    deployerAddress,
    blockNumber: receipt?.blockNumber ?? null,
    gasUsed: receipt?.gasUsed?.toString() ?? null,
    timestamp: new Date().toISOString(),
    explorerUrl: `https://explore.qore.network/tx/${txHash}`
  };

  const artifactPath = writeV2DeploymentArtifact(deploymentsDir, deploymentArtifact, receipt?.status);
  console.log(`Deployment metadata saved to: ${artifactPath}`);

  console.log("\n------------------------------------------------------------");
  console.log("  REQUIRED POST-DEPLOYMENT ACTIVATION SEQUENCE (V2):");
  console.log("------------------------------------------------------------");
  console.log("  1. Configure Trusted Fee Vault (Owner only):");
  console.log(`     settler.setTrustedFeeVault(feeVaultAddress)`);
  console.log("  2. Sequencer PQC Registration (Sequencer only, requires 10 QOR bond):");
  console.log(`     settler.registerSequencer(mlDsaPubKey, kemKeyHash, refundAddress, { value: 10 QOR })`);
  console.log("     NOTE: Sequencer PQC key must match on-chain Diana 0x...0a02 registration.");
  console.log("     If using deployer, use deployments/account-pqc-key.json.");
  console.log("     If using dedicated sequencer, register key via MsgRegisterPQCKey first.");
  console.log("------------------------------------------------------------");

  console.log("\n============================================================");
  console.log("  HACKATHON PORTAL BADGE SUBMISSION:");
  console.log("  Challenge: 'First contract with a PQC check'");
  console.log(`  Copy & Paste Tx Hash: ${txHash}`);
  console.log("============================================================\n");
}

main().catch((error) => {
  console.error("Deployment failed:", error);
  process.exitCode = 1;
});
