import { ethers } from "hardhat";
import * as fs from "fs";
import * as path from "path";
import { REQUIRED_BOND_WEI } from "./lib/deploymentGuards";
import {
  loadV2DeploymentAddress,
  prepareRegisterSequencerV2
} from "./lib/v2AdminActions";

/**
 * Registers the V2 sequencer on OreVeilSettler with 10.0 QOR bond and 0x...0a02 PQC validation.
 * Defaults strictly to DRY-RUN mode; requires --broadcast to send any transaction.
 */
async function main() {
  const broadcast =
    process.argv.includes("--broadcast") ||
    process.env.OREVEIL_BROADCAST?.trim().toLowerCase() === "true";
  const refundAddress = process.env.OREVEIL_REFUND_ADDRESS?.trim();
  if (!refundAddress) {
    throw new Error(
      "Missing OREVEIL_REFUND_ADDRESS environment variable. Provide the intended bond refund address explicitly."
    );
  }

  const [signer] = await ethers.getSigners();
  if (!signer) {
    throw new Error("No signer available. Check DEPLOYER_PRIVATE_KEY in .env");
  }

  const deploymentsDir = path.join(__dirname, "..", "deployments");
  const contractAddress =
    process.env.OREVEIL_SETTLER_V2_ADDRESS?.trim() ||
    loadV2DeploymentAddress(deploymentsDir);

  const dsaKeyPath =
    process.env.OREVEIL_SEQUENCER_KEY_PATH?.trim() ||
    path.join(deploymentsDir, "account-pqc-key.json");
  const kemKeyPath = path.join(deploymentsDir, "sequencer-kem-key.json");

  if (!fs.existsSync(dsaKeyPath)) {
    throw new Error(`Missing ML-DSA-87 key file at ${dsaKeyPath}`);
  }
  if (!fs.existsSync(kemKeyPath)) {
    throw new Error(`Missing ML-KEM-1024 key file at ${kemKeyPath}`);
  }

  const dsaJson = JSON.parse(fs.readFileSync(dsaKeyPath, "utf8"));
  const kemJson = JSON.parse(fs.readFileSync(kemKeyPath, "utf8"));
  if (!dsaJson.publicKey || !kemJson.publicKey) {
    throw new Error("Key file missing publicKey field");
  }

  const mlDsaPubKeyHex = dsaJson.publicKey.startsWith("0x")
    ? dsaJson.publicKey
    : `0x${dsaJson.publicKey}`;
  const kemPubBytes = Buffer.from(String(kemJson.publicKey).replace(/^0x/, ""), "hex");
  if (kemPubBytes.length !== 1568) {
    throw new Error(`Invalid ML-KEM-1024 public key length: ${kemPubBytes.length} (expected 1568)`);
  }
  const kemKeyHash = ethers.keccak256(kemPubBytes);

  const plan = await prepareRegisterSequencerV2({
    provider: ethers.provider,
    contractAddress,
    sequencerAddress: signer.address,
    refundAddress,
    mlDsaPubKeyHex,
    kemKeyHash,
    bondWei: REQUIRED_BOND_WEI,
    broadcast
  });

  console.log(`Mode:               ${plan.mode}`);
  console.log(`Contract:           ${plan.contractAddress}`);
  console.log(`Sequencer Caller:   ${plan.callerAddress}`);
  console.log(`Refund Recipient:   ${ethers.getAddress(refundAddress)}`);
  console.log(`KEM Key Hash:       ${kemKeyHash}`);
  console.log(`Bond Value:         ${ethers.formatEther(REQUIRED_BOND_WEI)} QOR`);
  for (const c of plan.checks) console.log(`  [OK] ${c}`);

  if (!broadcast) {
    console.log("\nDRY-RUN COMPLETE. No transaction signed or broadcast. Pass --broadcast to execute.");
    return;
  }

  const settler = await ethers.getContractAt("OreVeilSettler", plan.contractAddress, signer);
  const tx = await settler.registerSequencer(
    mlDsaPubKeyHex,
    kemKeyHash,
    ethers.getAddress(refundAddress),
    {
      value: REQUIRED_BOND_WEI,
      gasPrice: plan.gasPriceWei
    }
  );
  console.log(`registerSequencer tx: ${tx.hash}`);
  await tx.wait();
  console.log("Sequencer registered on-chain.");
}

main().catch((err) => {
  console.error("Sequencer registration failed:", err);
  process.exitCode = 1;
});
