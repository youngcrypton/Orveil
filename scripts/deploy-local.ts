import { ethers } from "hardhat";
import * as crypto from "crypto";
import { BatchSequencer } from "../sequencer/batchSequencer";
import { generateKemKeypair } from "../client/orderClient";
import { OreVeilSettler, MockERC20, MockPQCStatus, MockPQCVerifier } from "../typechain-types";

const PQC_VERIFIER_PRECOMPILE = "0x0000000000000000000000000000000000000a01";
const PQC_STATUS_PRECOMPILE = "0x0000000000000000000000000000000000000a02";
const LOCAL_HARDHAT_CHAIN_ID = 31337n;

/**
 * Local-only Hardhat deployment helper for jury evaluation.
 *
 * Strictly refuses any chainId other than 31337 so it can never broadcast
 * against QoreChain Diana Testnet (9800) or any external network.
 *
 * Note: Installs local Hardhat test doubles at 0x...0a01 and 0x...0a02 solely
 * to emulate precompile call interfaces on Hardhat EVM (chainId 31337). Real
 * NIST FIPS 204 (ML-DSA-87) and NIST FIPS 203 (ML-KEM-1024) keypairs are
 * generated locally; live QoreChain precompile verification is performed
 * separately on Diana Testnet via `npm run verify:v2` and `npm run verify:receipt`.
 */
async function main() {
  const network = await ethers.provider.getNetwork();
  if (network.chainId !== LOCAL_HARDHAT_CHAIN_ID) {
    throw new Error(
      `deploy-local.ts is strictly restricted to local Hardhat EVM (chainId 31337); refusing chainId ${network.chainId.toString()}.`
    );
  }

  const [owner, sequencer, feeVault, refundAddr] = await ethers.getSigners();
  const dsaKeypair = BatchSequencer.generateKeypair(crypto.randomBytes(32));
  const kemKeypair = generateKemKeypair();
  const kemKeyHash = ethers.keccak256(kemKeypair.publicKey);
  const dsaPubKeyHash = ethers.keccak256(dsaKeypair.publicKey);

  // Install local Hardhat test-double relays at QoreChain precompile addresses
  const StatusCtrlFactory = await ethers.getContractFactory("MockPQCStatus");
  const statusCtrl = (await StatusCtrlFactory.deploy()) as unknown as MockPQCStatus;
  await statusCtrl.waitForDeployment();
  await statusCtrl.configure(true, 1, ethers.hexlify(dsaKeypair.publicKey), true, false);

  const StatusRelayFactory = await ethers.getContractFactory("MockPQCStatusRelay");
  const statusRelay = await StatusRelayFactory.deploy(await statusCtrl.getAddress());
  await statusRelay.waitForDeployment();
  await ethers.provider.send("hardhat_setCode", [
    PQC_STATUS_PRECOMPILE,
    await ethers.provider.getCode(await statusRelay.getAddress())
  ]);

  const VerifierCtrlFactory = await ethers.getContractFactory("MockPQCVerifier");
  const verifierCtrl = (await VerifierCtrlFactory.deploy()) as unknown as MockPQCVerifier;
  await verifierCtrl.waitForDeployment();
  await verifierCtrl.configure(true, false);

  const VerifierRelayFactory = await ethers.getContractFactory("MockPQCVerifierRelay");
  const verifierRelay = await VerifierRelayFactory.deploy(await verifierCtrl.getAddress());
  await verifierRelay.waitForDeployment();
  await ethers.provider.send("hardhat_setCode", [
    PQC_VERIFIER_PRECOMPILE,
    await ethers.provider.getCode(await verifierRelay.getAddress())
  ]);

  // Deploy OreVeilSettler V2 and local MockERC20 (fUSD)
  const SettlerFactory = await ethers.getContractFactory("OreVeilSettler");
  const settler = (await SettlerFactory.deploy(owner.address)) as unknown as OreVeilSettler;
  await settler.waitForDeployment();
  const settlerAddress = await settler.getAddress();

  const MockERC20Factory = await ethers.getContractFactory("MockERC20");
  const fusd = (await MockERC20Factory.deploy("Fake USD", "fUSD")) as unknown as MockERC20;
  await fusd.waitForDeployment();
  const fusdAddress = await fusd.getAddress();

  await (await settler.connect(owner).setTimingParameters(600, 3600)).wait();
  await (await settler.connect(owner).setTrustedFeeVault(feeVault.address)).wait();
  await (await settler.connect(owner).setSupportedToken(fusdAddress, true)).wait();
  await (
    await settler.connect(sequencer).registerSequencer(
      dsaKeypair.publicKey,
      kemKeyHash,
      refundAddr.address,
      { value: ethers.parseEther("10.0") }
    )
  ).wait();

  const blockNumber = await ethers.provider.getBlockNumber();
  const bond = await settler.sequencerBond();
  const status = await settler.sequencerStatus();

  console.log("====================================================================");
  console.log("  OreVeil V2 — Local Hardhat Deployment Complete (chainId: 31337)");
  console.log("====================================================================");
  console.log(`  Mode:               LOCAL HARDHAT ONLY (Zero Diana Transactions)`);
  console.log(`  Block Number:       #${blockNumber}`);
  console.log(`  OreVeilSettler V2:  ${settlerAddress}`);
  console.log(`  Local Quote ERC20:  ${fusdAddress} (MockERC20 fUSD)`);
  console.log(`  Owner:              ${owner.address}`);
  console.log(`  Sequencer:          ${sequencer.address} (status=${status}, bond=${ethers.formatEther(bond)} QOR)`);
  console.log(`  Trusted Fee Vault:  ${feeVault.address}`);
  console.log(`  Challenge Window:   600s | Liveness Timeout: 3600s`);
  console.log(`  ML-DSA-87 PubKey:   ${dsaKeypair.publicKey.length} bytes (keccak256=${dsaPubKeyHash.slice(0, 18)}...)`);
  console.log(`  ML-KEM-1024 PubKey: ${kemKeypair.publicKey.length} bytes (keccak256=${kemKeyHash.slice(0, 18)}...)`);
  console.log("====================================================================");
}

main().catch((err) => {
  console.error("[deploy-local] FAILED:", err);
  process.exit(1);
});
