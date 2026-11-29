import { ethers } from "ethers";
import * as fs from "fs";
import * as path from "path";
import * as dotenv from "dotenv";
import { DIANA_CHAIN_ID, DEFAULT_DIANA_RPC } from "./lib/safetyGuards";
import {
  buildPortableSettlementReceiptFromChain,
  verifySettlementReceiptOffline,
  verifySettlementReceiptOnChain,
  PortableSettlementReceipt
} from "./lib/settlementReceipt";

dotenv.config();

const V2_SETTLER = "0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0";
const BATCH_1_SETTLE_TX = "0x5b691f9e7bd802318b4abc22e5dcfe7a0407bb1986670b699be2be4e1c9a074b";
const BATCH_1_WITHDRAWAL_TX = "0x142b21df215894bbd0e6cb53fa3543e1c537407bef8e9b933b7695464b5b1bdc";

async function main() {
  const args = process.argv.slice(2);
  const rpcUrl = process.env.DIANA_RPC_URL?.trim() || DEFAULT_DIANA_RPC;
  const offline = args.includes("--offline");

  if (args.includes("--generate-batch1")) {
    const outPath = path.join(process.cwd(), "deployments", "receipt-v2-batch1.json");
    const provider = new ethers.JsonRpcProvider(rpcUrl, undefined, {
      staticNetwork: ethers.Network.from(DIANA_CHAIN_ID)
    });
    const receipt = await buildPortableSettlementReceiptFromChain({
      provider,
      settlerAddress: V2_SETTLER,
      settleTxHash: BATCH_1_SETTLE_TX,
      withdrawalTxHash: BATCH_1_WITHDRAWAL_TX,
      withdrawalIndex: 0
    });
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(receipt, null, 2) + "\n", "utf8");
    console.log(`[PASS] Generated portable settlement receipt -> ${outPath}`);
    return;
  }

  const receiptPath =
    args.find((a) => !a.startsWith("-")) ??
    path.join(process.cwd(), "deployments", "receipt-v2-batch1.json");
  if (!fs.existsSync(receiptPath)) {
    throw new Error(`Settlement receipt file not found: ${receiptPath}`);
  }

  const receipt = JSON.parse(fs.readFileSync(receiptPath, "utf8")) as PortableSettlementReceipt;
  const report = offline
    ? verifySettlementReceiptOffline(receipt)
    : await verifySettlementReceiptOnChain(
        receipt,
        new ethers.JsonRpcProvider(rpcUrl, undefined, {
          staticNetwork: ethers.Network.from(receipt.chainId)
        })
      );

  console.log("================================================================================");
  console.log(`  OreVeil Portable Settlement Receipt Verification (${report.mode})`);
  console.log("================================================================================");
  console.log(`  Schema:   ${report.schemaVersion}`);
  console.log(`  Settler:  ${report.settlerAddress} (chainId=${report.chainId}, batchId=${report.batchId})`);
  console.log(`  Verdict:  ${report.valid ? "VALID [PASSED]" : "INVALID [FAILED]"}`);
  console.log("--------------------------------------------------------------------------------");
  for (const c of report.checks) {
    console.log(`  [${c.passed ? "PASS" : "FAIL"}] ${c.name}: ${c.details}`);
  }
  console.log("================================================================================");

  if (!report.valid) {
    process.exit(1);
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error("[FAIL] Receipt verification error:", err?.message ?? err);
    process.exit(1);
  });
}
