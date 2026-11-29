import "dotenv/config";
import { ethers } from "ethers";
import * as fs from "fs";
import * as path from "path";
import {
  EXPECTED_V2_CHALLENGE_WINDOW,
  EXPECTED_V2_LIVENESS_TIMEOUT,
  V2_DEPLOYMENT_FILENAME,
  resolveExpectedVerifyAddresses,
  verifyV2Deployment,
  formatPostDeploymentReport
} from "./lib/deploymentGuards";

/**
 * Read-only post-deployment verification script for OreVeil V2 on Diana Testnet.
 * Performs zero state-mutating calls or transactions.
 */
async function main() {
  const artifactPath = path.join(__dirname, "..", "deployments", V2_DEPLOYMENT_FILENAME);
  if (!fs.existsSync(artifactPath)) {
    throw new Error(
      `Cannot verify V2 deployment: ${artifactPath} does not exist yet.`
    );
  }
  const deployment = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
  const contractAddress = deployment.contractAddress;
  if (!contractAddress) {
    throw new Error(`Invalid deployment metadata at ${artifactPath}: missing contractAddress`);
  }
  if (!deployment.deployerAddress) {
    throw new Error(`Invalid deployment metadata at ${artifactPath}: missing deployerAddress`);
  }

  const dsaKeyPath =
    process.env.OREVEIL_SEQUENCER_KEY_PATH?.trim() ||
    path.join(__dirname, "..", "deployments", "account-pqc-key.json");
  const kemKeyPath = path.join(__dirname, "..", "deployments", "sequencer-kem-key.json");
  const settlerJsonPath = path.join(
    __dirname,
    "..",
    "artifacts",
    "contracts",
    "OreVeilSettler.sol",
    "OreVeilSettler.json"
  );

  if (!fs.existsSync(dsaKeyPath)) {
    throw new Error(`Missing required ML-DSA-87 key file at ${dsaKeyPath}`);
  }
  const dsaJson = JSON.parse(fs.readFileSync(dsaKeyPath, "utf8"));
  if (!dsaJson.publicKey) {
    throw new Error(`Invalid ML-DSA-87 key file at ${dsaKeyPath}: missing publicKey`);
  }
  const expectedDsaKeyHash = ethers.keccak256(
    Buffer.from(String(dsaJson.publicKey).replace(/^0x/, ""), "hex")
  );

  if (!fs.existsSync(kemKeyPath)) {
    throw new Error(`Missing required ML-KEM-1024 key file at ${kemKeyPath}`);
  }
  const kemJson = JSON.parse(fs.readFileSync(kemKeyPath, "utf8"));
  if (!kemJson.publicKey) {
    throw new Error(`Invalid ML-KEM-1024 key file at ${kemKeyPath}: missing publicKey`);
  }
  const expectedKemKeyHash = ethers.keccak256(
    Buffer.from(String(kemJson.publicKey).replace(/^0x/, ""), "hex")
  );

  if (!fs.existsSync(settlerJsonPath)) {
    throw new Error(
      `Missing compiled Settler artifact at ${settlerJsonPath}. Run 'npx hardhat compile' first.`
    );
  }
  const settlerArtifact = JSON.parse(fs.readFileSync(settlerJsonPath, "utf8"));
  const expectedDeployedBytecode: string = settlerArtifact.deployedBytecode;

  const {
    expectedFeeVault,
    expectedRefundAddress,
    feeVaultSource,
    refundAddressSource,
    skippedWarnings
  } = resolveExpectedVerifyAddresses(process.env);
  for (const w of skippedWarnings) {
    console.warn(`[WARN] ${w}`);
  }
  if (feeVaultSource !== "NONE") {
    console.log(`Expected Fee Vault (${feeVaultSource}): ${expectedFeeVault}`);
  }
  if (refundAddressSource !== "NONE") {
    console.log(`Expected Refund Address (${refundAddressSource}): ${expectedRefundAddress}`);
  }
  const expectedChallengeWindow = process.env.OREVEIL_EXPECTED_CHALLENGE_WINDOW?.trim()
    ? BigInt(process.env.OREVEIL_EXPECTED_CHALLENGE_WINDOW.trim())
    : EXPECTED_V2_CHALLENGE_WINDOW;
  const expectedLivenessTimeout = process.env.OREVEIL_EXPECTED_LIVENESS_TIMEOUT?.trim()
    ? BigInt(process.env.OREVEIL_EXPECTED_LIVENESS_TIMEOUT.trim())
    : EXPECTED_V2_LIVENESS_TIMEOUT;

  const provider = new ethers.JsonRpcProvider(
    process.env.DIANA_RPC_URL || "https://evm-testnet.qore.host"
  );

  const report = await verifyV2Deployment({
    provider,
    contractAddress,
    expectedChainId: 9800,
    expectedDeployedBytecode,
    expectedOwner: deployment.deployerAddress,
    expectedFeeVault,
    expectedRefundAddress,
    expectedChallengeWindow,
    expectedLivenessTimeout,
    expectedDsaKeyHash,
    expectedKemKeyHash,
    requireActiveSequencer: true,
    checkPqcPrecompile: true
  });

  console.log(formatPostDeploymentReport(report));
  if (report.status !== "PASSED") {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error("Post-deployment verification failed:", err);
  process.exitCode = 1;
});
