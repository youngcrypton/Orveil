import * as fs from "fs";
import * as path from "path";
import * as dotenv from "dotenv";
import {
  deriveEvmAccount,
  evmToQor,
  EthNativeSigner
} from "@qorechain/sdk";
import { pqKeyFromSeed } from "@qorechain/qoresign";
import {
  DIANA_CHAIN_ID,
  DEFAULT_DEPLOYER_COSMOS,
  DEFAULT_DIANA_REST,
  DEFAULT_EVM_WINDOW_BLOCKS,
  DEFAULT_EVM_WINDOW_MAX_TXS,
  DEFAULT_EVM_WINDOW_MAX_VALUE_UQOR,
  DEFAULT_EVM_WINDOW_COSMOS_FEE_UQOR,
  DEFAULT_EVM_WINDOW_COSMOS_GAS,
  buildEvmWindowOpenParams,
  queryEvmWindowStatus
} from "./lib/safetyGuards";

dotenv.config();

const REST_URL = DEFAULT_DIANA_REST;
const COSMOS_CHAIN_ID = "qorechain-diana";

export interface ReopenWindowArgs {
  broadcast: boolean;
  mode: "DRY_RUN" | "BROADCAST";
}

export function parseReopenWindowArgs(argv: string[]): ReopenWindowArgs {
  let hasBroadcast = false;
  let hasDryRun = false;

  for (const arg of argv) {
    if (arg === "--broadcast") {
      hasBroadcast = true;
    } else if (arg === "--dry-run") {
      hasDryRun = true;
    } else if (arg.startsWith("-")) {
      throw new Error(`Invalid argument for reopen-evm-window.ts: ${arg}. Allowed flags: --dry-run, --broadcast`);
    } else {
      throw new Error(`Unexpected positional argument for reopen-evm-window.ts: ${arg}`);
    }
  }

  if (hasBroadcast && hasDryRun) {
    throw new Error("Conflicting flags: cannot pass both --dry-run and --broadcast");
  }

  return {
    broadcast: hasBroadcast,
    mode: hasBroadcast ? "BROADCAST" : "DRY_RUN"
  };
}

export function prepareReopenEvmWindow(params?: {
  senderCosmosAddress?: string;
  blocks?: bigint;
  maxTxs?: bigint;
  maxValueUqor?: bigint;
}) {
  const sender = params?.senderCosmosAddress?.trim() || DEFAULT_DEPLOYER_COSMOS;
  const blocks = params?.blocks ?? DEFAULT_EVM_WINDOW_BLOCKS;
  const maxTxs = params?.maxTxs ?? DEFAULT_EVM_WINDOW_MAX_TXS;
  const maxValueUqor = params?.maxValueUqor ?? DEFAULT_EVM_WINDOW_MAX_VALUE_UQOR;

  const windowMsg = buildEvmWindowOpenParams({
    sender,
    blocks,
    maxTxs,
    maxValueUqor,
    allowedTargets: [],
    nativeOnly: false
  });

  return {
    mode: "DRY_RUN" as const,
    evmChainId: DIANA_CHAIN_ID,
    cosmosChainId: COSMOS_CHAIN_ID,
    sender,
    blocks,
    maxTxs,
    maxValueUqor,
    nativeOnly: false,
    allowedTargets: [] as string[],
    cosmosFeeUqor: DEFAULT_EVM_WINDOW_COSMOS_FEE_UQOR,
    cosmosGas: DEFAULT_EVM_WINDOW_COSMOS_GAS,
    windowMsg
  };
}

async function broadcastTx(txRawBytes: Uint8Array): Promise<string> {
  const base64Tx = Buffer.from(txRawBytes).toString("base64");
  const res = await fetch(`${REST_URL}/cosmos/tx/v1beta1/txs`, {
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

async function waitForTx(txHash: string): Promise<any> {
  console.log(`Waiting for transaction ${txHash} to be mined on Diana Testnet...`);
  for (let i = 0; i < 20; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    try {
      const res = await fetch(`${REST_URL}/cosmos/tx/v1beta1/txs/${txHash}`);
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

async function getAccountInfo(address: string): Promise<{ accountNumber: bigint; sequence: bigint }> {
  const res = await fetch(`${REST_URL}/cosmos/auth/v1beta1/accounts/${address}`);
  const data = await res.json();
  const acc = data.account?.base_account || data.account;
  return {
    accountNumber: BigInt(acc.account_number),
    sequence: BigInt(acc.sequence)
  };
}

async function main() {
  const { broadcast, mode } = parseReopenWindowArgs(process.argv.slice(2));
  console.log(`=== OreVeil Unscoped EVM Authorization Window (${mode}) ===`);

  if (!broadcast) {
    const plan = prepareReopenEvmWindow({ senderCosmosAddress: DEFAULT_DEPLOYER_COSMOS });
    console.log(`Deployer Cosmos:   ${plan.sender}`);
    console.log(`Target Chain:      ${plan.cosmosChainId} (EVM chainId=${plan.evmChainId})`);
    console.log(`Window Blocks:     ${plan.blocks}`);
    console.log(`Max Txs:           ${plan.maxTxs}`);
    console.log(`Max Value:         ${plan.maxValueUqor} uqor (100 QOR)`);
    console.log(`Target Scope:      [] (unscoped — required for contract creation)`);
    console.log(`nativeOnly:        ${plan.nativeOnly}`);
    console.log(`Cosmos Fee:        ${plan.cosmosFeeUqor} uqor (gas=${plan.cosmosGas})`);
    console.log("\nDRY-RUN COMPLETE (SIMULATED ONLY — NO SIGNER INITIALIZED, NO TRANSACTION SIGNED OR BROADCAST). Pass --broadcast to execute.");
    return;
  }

  const phrase = process.env.DEPLOYER_PRIVATE_KEY?.trim();
  if (!phrase) throw new Error("DEPLOYER_PRIVATE_KEY missing in .env");

  const ethAcc = await deriveEvmAccount(phrase);
  const cosmosAddress = evmToQor(ethAcc.address);
  console.log(`Deployer Address (EVM):    ${ethAcc.address}`);
  console.log(`Deployer Address (Cosmos): ${cosmosAddress}\n`);

  const accountKeyPath = path.join(__dirname, "..", "deployments", "account-pqc-key.json");
  if (!fs.existsSync(accountKeyPath)) {
    throw new Error(`Account PQC key not found at ${accountKeyPath}`);
  }
  const saved = JSON.parse(fs.readFileSync(accountKeyPath, "utf8"));
  const seed = Buffer.from(saved.seed.replace("0x", ""), "hex");
  const pqKeypair = pqKeyFromSeed(seed);
  console.log("Loaded existing Account PQC key from deployments/account-pqc-key.json");

  const currentWin = await queryEvmWindowStatus({ restUrl: REST_URL, address: cosmosAddress });
  if (
    currentWin.live &&
    currentWin.nativeOnly === false &&
    currentWin.allowedTargets &&
    currentWin.allowedTargets.length > 0 &&
    !process.argv.includes("--force")
  ) {
    throw new Error(
      `Refusing to replace active scoped EVM window (allowedTargets=[${currentWin.allowedTargets.join(", ")}], ${currentWin.remainingBlocks} blocks left) with an unscoped window. Pass --force to override.`
    );
  }

  const { accountNumber, sequence } = await getAccountInfo(cosmosAddress);
  console.log(`Current Account Number: ${accountNumber}, Sequence: ${sequence}\n`);

  const plan = prepareReopenEvmWindow({ senderCosmosAddress: cosmosAddress });
  console.log(
    `--- Broadcasting EVM Authorization Window (${plan.blocks} blocks, ${plan.maxTxs} txs, ${plan.maxValueUqor} uqor = 100 QOR) ---`
  );

  const hybridSigner = new EthNativeSigner(
    {
      cosmos: cosmosAddress,
      privateKey: "0x" + Buffer.from(ethAcc.privateKey).toString("hex"),
      publicKey: "0x" + Buffer.from(ethAcc.publicKey).toString("hex"),
      pqc: pqKeypair
    } as any,
    { signMode: "hybrid", rest: REST_URL, signBytesVersion: "v2" }
  );

  const windowSignParams = {
    chainId: COSMOS_CHAIN_ID,
    accountNumber,
    sequence,
    fee: {
      amount: [{ denom: "uqor", amount: plan.cosmosFeeUqor.toString() }],
      gas: plan.cosmosGas.toString()
    },
    messages: [plan.windowMsg],
    signBytesVersion: "v2" as any
  };

  const signedWindow = hybridSigner.sign(windowSignParams);
  const windowTxHash = await broadcastTx(signedWindow.txRawBytes);
  console.log(`Open EVM Window Tx Broadcast: ${windowTxHash}`);
  const receipt = await waitForTx(windowTxHash);
  console.log(`[SUCCESS] EVM Authorization Window is now OPEN on Diana Testnet at block ${receipt.height}!\n`);
  console.log(`Explorer Link: https://explore.qore.network/tx/${windowTxHash}`);
}

if (require.main === module) {
  main().catch((e) => {
    console.error("Error:", e?.message || e);
    process.exit(1);
  });
}
