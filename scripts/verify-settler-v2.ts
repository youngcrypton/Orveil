import "dotenv/config";
import { ethers } from "ethers";
import * as fs from "fs";
import * as path from "path";
import { evmToQor } from "@qorechain/sdk";
import { validateQoreChainKemRecord, QoreChainKemKeyResponse } from "../client/orderClient";
import {
  EXPECTED_V2_CHALLENGE_WINDOW,
  EXPECTED_V2_LIVENESS_TIMEOUT,
  V2_DEPLOYMENT_FILENAME,
  resolveExpectedVerifyAddresses,
  verifyV2Deployment,
  formatPostDeploymentReport
} from "./lib/deploymentGuards";

const DEFAULT_COSMOS_REST = "https://api-testnet.qore.host";

/**
 * Resolves the expected ML-DSA-87 public-key hash from either a local operator key file
 * or the committed public settlement receipt artifact (`deployments/receipt-v2-batch1.json`),
 * allowing zero-key read-only verification on a fresh repository clone.
 */
function resolveExpectedDsaKeyHash(deploymentsDir: string, forcePublicOnly: boolean): {
  hash?: string;
  source: string;
} {
  const dsaKeyPath =
    process.env.OREVEIL_SEQUENCER_KEY_PATH?.trim() ||
    path.join(deploymentsDir, "account-pqc-key.json");

  if (!forcePublicOnly && fs.existsSync(dsaKeyPath)) {
    const dsaJson = JSON.parse(fs.readFileSync(dsaKeyPath, "utf8"));
    if (!dsaJson.publicKey) {
      throw new Error(`Invalid ML-DSA-87 key file at ${dsaKeyPath}: missing publicKey`);
    }
    return {
      hash: ethers.keccak256(Buffer.from(String(dsaJson.publicKey).replace(/^0x/, ""), "hex")),
      source: `local key file (${path.basename(dsaKeyPath)})`
    };
  }

  const receiptPath = path.join(deploymentsDir, "receipt-v2-batch1.json");
  if (fs.existsSync(receiptPath)) {
    const receiptJson = JSON.parse(fs.readFileSync(receiptPath, "utf8"));
    if (receiptJson.sequencerPublicKeyHash) {
      return {
        hash: String(receiptJson.sequencerPublicKeyHash),
        source: "public receipt artifact (deployments/receipt-v2-batch1.json)"
      };
    }
  }

  return { hash: undefined, source: "on-chain 0x...0a02 parity only" };
}

/**
 * Resolves the expected ML-KEM-1024 public-key hash from either a local operator key file
 * or the live QoreChain Cosmos KEM registry (`/qorechain/pqc/v1/kem/{qorAddr}`).
 */
async function resolveExpectedKemKeyHash(
  deploymentsDir: string,
  deployerEvmAddress: string,
  forcePublicOnly: boolean
): Promise<{ hash?: string; source: string }> {
  const kemKeyPath = path.join(deploymentsDir, "sequencer-kem-key.json");
  if (!forcePublicOnly && fs.existsSync(kemKeyPath)) {
    const kemJson = JSON.parse(fs.readFileSync(kemKeyPath, "utf8"));
    if (!kemJson.publicKey) {
      throw new Error(`Invalid ML-KEM-1024 key file at ${kemKeyPath}: missing publicKey`);
    }
    return {
      hash: ethers.keccak256(Buffer.from(String(kemJson.publicKey).replace(/^0x/, ""), "hex")),
      source: `local key file (${path.basename(kemKeyPath)})`
    };
  }

  try {
    const cosmosRest = (process.env.COSMOS_REST_URL || process.env.DIANA_COSMOS_REST || DEFAULT_COSMOS_REST).replace(
      /\/+$/,
      ""
    );
    const qorAddr = evmToQor(deployerEvmAddress);
    const res = await fetch(`${cosmosRest}/qorechain/pqc/v1/kem/${qorAddr}`);
    if (res.ok) {
      const payload = (await res.json()) as QoreChainKemKeyResponse;
      const pubBytes = validateQoreChainKemRecord(payload, qorAddr);
      return {
        hash: ethers.keccak256(pubBytes),
        source: `live Diana Cosmos KEM registry (${qorAddr})`
      };
    }
  } catch {
    // Fall through to non-zero on-chain check if Cosmos REST is temporarily unreachable
  }

  return { hash: undefined, source: "on-chain non-zero commitment check" };
}

/**
 * Read-only post-deployment verification script for OreVeil V2 on Diana Testnet.
 * Performs zero state-mutating calls or transactions and requires zero private keys.
 */
async function main() {
  const forcePublicOnly = process.argv.includes("--public-only");
  const deploymentsDir = path.join(__dirname, "..", "deployments");
  const artifactPath = path.join(deploymentsDir, V2_DEPLOYMENT_FILENAME);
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

  const dsaResolved = resolveExpectedDsaKeyHash(deploymentsDir, forcePublicOnly);
  const kemResolved = await resolveExpectedKemKeyHash(deploymentsDir, deployment.deployerAddress, forcePublicOnly);
  console.log(`ML-DSA-87 hash source : ${dsaResolved.source}`);
  console.log(`ML-KEM-1024 hash source: ${kemResolved.source}`);

  const settlerJsonPath = path.join(
    __dirname,
    "..",
    "artifacts",
    "contracts",
    "OreVeilSettler.sol",
    "OreVeilSettler.json"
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
    expectedImmutableReferences: settlerArtifact.immutableReferences,
    expectedLinkReferences: settlerArtifact.deployedLinkReferences,
    expectedOwner: deployment.deployerAddress,
    expectedFeeVault,
    expectedRefundAddress,
    expectedChallengeWindow,
    expectedLivenessTimeout,
    expectedDsaKeyHash: dsaResolved.hash,
    expectedKemKeyHash: kemResolved.hash,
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
