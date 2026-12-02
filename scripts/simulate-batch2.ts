import { runIsolatedBatch2Simulation } from "./lib/batch2Simulation";

async function main() {
  console.log("================================================================================");
  console.log("  OREVEIL BATCH 2 ISOLATED SIMULATION (OFFLINE, ZERO LIVE TX, ZERO PROD DB)");
  console.log("================================================================================");

  const res = await runIsolatedBatch2Simulation();

  console.log(`  Mode:                        ${res.simulationMode}`);
  console.log(`  V2 Signing Key Verified:     ${res.signingKeyVerified} (${res.signingKeyHash})`);
  console.log(`  Batch ID:                    ${res.batchId}`);
  console.log(`  Previous State Root (B1):    ${res.prevStateRoot}`);
  console.log(`  New State Root (Simulated):  ${res.newStateRoot}`);
  console.log(`  Withdrawal Root (Simulated): ${res.withdrawalRoot}`);
  console.log(`  DA Payload Hash:             ${res.dataHash} (${res.daPayloadLengthBytes} bytes)`);
  console.log(`  ML-DSA-87 Signature:         ${res.signatureLengthBytes} bytes (verified=${res.signatureVerifiedLocally})`);
  console.log(`  Cleared Volume (wei):        ${res.clearedVolumeWei} (price=${res.clearingPrice})`);
  console.log(`  Post-B2 Owner Native (wei):  ${res.postBatch2OwnerNativeWei}`);
  console.log(`  Post-B2 Bob Native (wei):    ${res.postBatch2CounterpartyNativeWei}`);
  console.log(`  Offline Receipt Verifier:    ${res.offlineReceiptValid ? "VALID [PASSED]" : "FAILED"}`);
  console.log(`  Watchtower Replay (In-Mem):  verified=${res.watchtowerVerified}, status=${res.watchtowerIntegrityStatus}, batchId=${res.watchtowerLatestBatchId}, alerts=${res.watchtowerFraudAlerts}`);
  console.log("================================================================================");
}

main().catch((err) => {
  console.error("Batch 2 isolated simulation failed:", err);
  process.exit(1);
});
