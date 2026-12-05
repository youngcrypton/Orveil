import * as fs from "fs";
import * as path from "path";
import * as dotenv from "dotenv";
import { ethers } from "ethers";
import {
  deriveEvmAccount,
  evmToQor,
  fetchEvmWindow,
  EthNativeSigner
} from "@qorechain/sdk";
import { pqKeyFromSeed } from "@qorechain/qoresign";
import {
  DIANA_CHAIN_ID,
  DEFAULT_DIANA_REST,
  DEFAULT_DIANA_RPC,
  DEFAULT_EVM_WINDOW_BLOCKS,
  DEFAULT_EVM_WINDOW_MAX_TXS,
  DEFAULT_EVM_WINDOW_MAX_VALUE_UQOR,
  DEFAULT_EVM_WINDOW_COSMOS_FEE_UQOR,
  DEFAULT_EVM_WINDOW_COSMOS_GAS,
  buildEvmWindowOpenParams
} from "./lib/safetyGuards";
import { loadV2DeploymentAddress } from "./lib/v2AdminActions";
import { withTransientReadRetry } from "./lib/deploymentGuards";

dotenv.config();

const COSMOS_CHAIN_ID = "qorechain-diana";

async function broadcastTx(restUrl: string, txRawBytes: Uint8Array): Promise<string> {
  const base64Tx = Buffer.from(txRawBytes).toString("base64");
  const res = await fetch(`${restUrl}/cosmos/tx/v1beta1/txs`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ tx_bytes: base64Tx, mode: "BROADCAST_MODE_SYNC" })
  });
  const data = await res.json();
  if (!res.ok || data.tx_response?.code !== 0) {
    throw new Error(`Broadcast failed: ${JSON.stringify(data)}`);
  }
  return data.tx_response.txhash;
}

async function waitForTx(restUrl: string, txHash: string): Promise<any> {
  console.log(`Waiting for transaction ${txHash} to be mined on Diana Testnet...`);
  for (let i = 0; i < 20; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    try {
      const res = await fetch(`${restUrl}/cosmos/tx/v1beta1/txs/${txHash}`);
      if (res.ok) {
        const data = await res.json();
        if (data.tx_response && data.tx_response.height !== "0") {
          if (data.tx_response.code !== 0) {
            throw new Error(`Tx failed with code ${data.tx_response.code}: ${data.tx_response.raw_log}`);
          }
          return data.tx_response;
        }
      }
    } catch (e: any) {
      if (e.message && e.message.includes("code")) throw e;
    }
  }
  throw new Error(`Transaction ${txHash} timed out waiting for confirmation`);
}

async function getAccountInfo(restUrl: string, address: string): Promise<{ accountNumber: bigint; sequence: bigint }> {
  const res = await fetch(`${restUrl}/cosmos/auth/v1beta1/accounts/${address}`);
  if (!res.ok) {
    throw new Error(`Failed to fetch Cosmos account ${address}: HTTP ${res.status}`);
  }
  const data = await res.json();
  const acc = data.account?.base_account || data.account;
  return {
    accountNumber: BigInt(acc.account_number),
    sequence: BigInt(acc.sequence)
  };
}

/**
 * Opens a scoped EVM authorization window targeting ONLY the deployed OreVeilSettler V2 contract.
 * Defaults strictly to DRY-RUN mode; requires --broadcast to sign or send any transaction.
 */
export async function prepareScopedEvmWindow(params?: {
  deploymentsDir?: string;
  rpcUrl?: string;
  restUrl?: string;
  expectedTargetAddress?: string;
  senderCosmosAddress?: string;
}) {
  const deploymentsDir = params?.deploymentsDir ?? path.join(__dirname, "..", "deployments");
  const rpcUrl = params?.rpcUrl ?? process.env.DIANA_RPC_URL?.trim() ?? DEFAULT_DIANA_RPC;
  const restUrl = params?.restUrl ?? DEFAULT_DIANA_REST;

  // 1. Require valid deployments/diana-v2.json (chainId 9800, valid non-zero contractAddress)
  const v2Address = loadV2DeploymentAddress(deploymentsDir);
  if (
    params?.expectedTargetAddress &&
    ethers.getAddress(params.expectedTargetAddress) !== v2Address
  ) {
    throw new Error(
      `Target address mismatch: expected=${params.expectedTargetAddress}, diana-v2.json=${v2Address}`
    );
  }

  // 2. Require Diana EVM Chain ID 9800 (retrying transient DNS/RPC cold starts)
  const provider = new ethers.JsonRpcProvider(rpcUrl);
  const net = await withTransientReadRetry(() => provider.getNetwork());
  if (Number(net.chainId) !== DIANA_CHAIN_ID) {
    throw new Error(`Invalid network: expected Diana chainId ${DIANA_CHAIN_ID}, got ${Number(net.chainId)}`);
  }

  // 3. Build & validate scoped MsgOpenEVMWindow (blocks=17280, maxTxs=1000, maxValue=100_000_000 uqor, nativeOnly=false, allowedTargets=[v2Address])
  const sender = params?.senderCosmosAddress ?? "qor1000000000000000000000000000000000000000";
  const windowMsg = buildEvmWindowOpenParams({
    sender,
    blocks: DEFAULT_EVM_WINDOW_BLOCKS,
    maxTxs: DEFAULT_EVM_WINDOW_MAX_TXS,
    maxValueUqor: DEFAULT_EVM_WINDOW_MAX_VALUE_UQOR,
    allowedTargets: [v2Address],
    nativeOnly: false
  });

  const msgVal = windowMsg.value as any;
  if (
    !Array.isArray(msgVal.allowedTargets) ||
    msgVal.allowedTargets.length !== 1 ||
    ethers.getAddress(msgVal.allowedTargets[0]) !== v2Address
  ) {
    throw new Error(`Scoped window allowedTargets validation failed: ${JSON.stringify(msgVal.allowedTargets)}`);
  }

  return {
    chainId: Number(net.chainId),
    cosmosChainId: COSMOS_CHAIN_ID,
    v2Address,
    restUrl,
    windowMsg
  };
}

export function parseScopedWindowArgs(argv: string[]): { broadcast: boolean } {
  let broadcast = false;
  for (const arg of argv) {
    if (arg === "--broadcast") {
      broadcast = true;
    } else {
      throw new Error(
        `Invalid argument "${arg}". Only "--broadcast" is supported; default execution is dry-run.`
      );
    }
  }
  return { broadcast };
}

export function verifyScopedWindowResponse(
  verified: { found: boolean; live: boolean; allowedTargets: string[] },
  expectedTargetAddress: string
): void {
  const normalizedExpected = ethers.getAddress(expectedTargetAddress);
  if (!verified.found || !verified.live) {
    throw new Error(`Post-broadcast verification failed: window not live (${JSON.stringify(verified)})`);
  }
  if (
    !Array.isArray(verified.allowedTargets) ||
    verified.allowedTargets.length !== 1 ||
    ethers.getAddress(verified.allowedTargets[0]) !== normalizedExpected
  ) {
    throw new Error(
      `Post-broadcast allowedTargets mismatch: expected=[${normalizedExpected}], actual=${JSON.stringify(verified.allowedTargets)}`
    );
  }
}

async function main() {
  const { broadcast } = parseScopedWindowArgs(process.argv.slice(2));
  const mode = broadcast ? "BROADCAST" : "DRY_RUN";
  console.log(`=== OreVeil V2 Scoped EVM Authorization Window (${mode}) ===`);

  const phrase = process.env.DEPLOYER_PRIVATE_KEY?.trim();
  const deploymentsDir = path.join(__dirname, "..", "deployments");

  if (!broadcast) {
    // Dry-run validates diana-v2.json, Diana chainId 9800, and SDK scoped message encoding without requiring private key broadcast
    let cosmosAddress = "qor10hnadnrnqqh5ffmrxsuj24wf5nwupdtp0zw8kt";
    let evmAddress = "(derived when DEPLOYER_PRIVATE_KEY is set)";
    if (phrase) {
      const ethAcc = await deriveEvmAccount(phrase);
      evmAddress = ethAcc.address;
      cosmosAddress = evmToQor(ethAcc.address);
    }
    const plan = await prepareScopedEvmWindow({
      deploymentsDir,
      expectedTargetAddress: process.env.OREVEIL_SETTLER_V2_ADDRESS?.trim() || undefined,
      senderCosmosAddress: cosmosAddress
    });
    console.log(`Deployer EVM:      ${evmAddress}`);
    console.log(`Deployer Cosmos:   ${cosmosAddress}`);
    console.log(`Chain ID:          ${plan.chainId} (${plan.cosmosChainId})`);
    console.log(`Target V2 Settler: ${plan.v2Address}`);
    console.log(`Parameters:        blocks=${DEFAULT_EVM_WINDOW_BLOCKS}, maxTxs=${DEFAULT_EVM_WINDOW_MAX_TXS}, maxValue=${DEFAULT_EVM_WINDOW_MAX_VALUE_UQOR} uqor, nativeOnly=false`);
    console.log(`allowedTargets:    ${JSON.stringify((plan.windowMsg.value as any).allowedTargets)}`);
    console.log("\nDRY-RUN COMPLETE. No transaction signed or broadcast. Pass --broadcast to execute.");
    return;
  }

  if (!phrase) {
    throw new Error("DEPLOYER_PRIVATE_KEY missing in .env");
  }

  const ethAcc = await deriveEvmAccount(phrase);
  const cosmosAddress = evmToQor(ethAcc.address);
  const plan = await prepareScopedEvmWindow({
    deploymentsDir,
    expectedTargetAddress: process.env.OREVEIL_SETTLER_V2_ADDRESS?.trim() || undefined,
    senderCosmosAddress: cosmosAddress
  });

  const accountKeyPath = path.join(deploymentsDir, "account-pqc-key.json");
  if (!fs.existsSync(accountKeyPath)) {
    throw new Error(`Account PQC key not found at ${accountKeyPath}`);
  }
  const saved = JSON.parse(fs.readFileSync(accountKeyPath, "utf8"));
  const seed = Buffer.from(saved.seed.replace(/^0x/, ""), "hex");
  const pqKeypair = pqKeyFromSeed(seed);

  const { accountNumber, sequence } = await getAccountInfo(plan.restUrl, cosmosAddress);
  const hybridSigner = new EthNativeSigner(
    {
      cosmos: cosmosAddress,
      privateKey: "0x" + Buffer.from(ethAcc.privateKey).toString("hex"),
      publicKey: "0x" + Buffer.from(ethAcc.publicKey).toString("hex"),
      pqc: pqKeypair
    } as any,
    { signMode: "hybrid", rest: plan.restUrl, signBytesVersion: "v2" }
  );

  const signedWindow = hybridSigner.sign({
    chainId: COSMOS_CHAIN_ID,
    accountNumber,
    sequence,
    fee: {
      amount: [{ denom: "uqor", amount: DEFAULT_EVM_WINDOW_COSMOS_FEE_UQOR.toString() }],
      gas: DEFAULT_EVM_WINDOW_COSMOS_GAS.toString()
    },
    messages: [plan.windowMsg],
    signBytesVersion: "v2" as any
  });

  const windowTxHash = await broadcastTx(plan.restUrl, signedWindow.txRawBytes);
  console.log(`Scoped EVM Window Tx Broadcast: ${windowTxHash}`);
  const receipt = await waitForTx(plan.restUrl, windowTxHash);
  console.log(`Mined at height ${receipt.height}. Verifying via REST...`);

  const verified = await fetchEvmWindow({ rest: plan.restUrl, address: cosmosAddress });
  verifyScopedWindowResponse(verified, plan.v2Address);
  console.log(`[SUCCESS] Scoped EVM Authorization Window verified for ${plan.v2Address}!`);
}

if (require.main === module) {
  main().catch((e) => {
    console.error("Scoped EVM window error:", e?.message || e);
    process.exit(1);
  });
}
