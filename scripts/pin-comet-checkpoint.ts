import * as fs from "fs";
import * as path from "path";
import * as dotenv from "dotenv";
import {
  CometSignedCommitResponse,
  CometValidatorEntry,
  TrustedCometCheckpointInput,
  verifyAndBuildTrustedCheckpoint
} from "../sequencer/depositIngestor";

dotenv.config();

const DEFAULT_COSMOS_REST = process.env.DIANA_COSMOS_REST?.trim() || "https://api-testnet.qore.host";
const DEFAULT_COSMOS_RPC = process.env.DIANA_COSMOS_RPC?.trim() || "https://rpc-testnet.qore.host";
const DEFAULT_CHAIN_ID = "qorechain-diana";

async function fetchJson<T>(url: string): Promise<T> {
  const res = await fetch(url, { headers: { Accept: "application/json" } });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${url}: ${await res.text()}`);
  }
  return (await res.json()) as T;
}

async function fetchAllValidatorsRpc(rpcUrl: string, height: number): Promise<CometValidatorEntry[]> {
  const all: CometValidatorEntry[] = [];
  let page = 1;
  const perPage = 100;
  for (;;) {
    const data = await fetchJson<{
      result?: { validators?: CometValidatorEntry[]; count?: string; total?: string };
    }>(`${rpcUrl.replace(/\/+$/, "")}/validators?height=${height}&page=${page}&per_page=${perPage}`);
    const batch = data.result?.validators ?? [];
    all.push(...batch);
    const total = Number(data.result?.total ?? batch.length);
    if (all.length >= total || batch.length === 0) break;
    page += 1;
  }
  return all;
}

function normalizeHexHash(h: string): string {
  return h.trim().replace(/^0x/i, "").toLowerCase();
}

export async function pinCometCheckpoint(opts?: {
  restUrl?: string;
  rpcUrl?: string;
  outPath?: string;
  cosmosChainId?: string;
  height?: number;
}): Promise<{ outPath: string; checkpoint: TrustedCometCheckpointInput }> {
  const restUrl = (opts?.restUrl ?? DEFAULT_COSMOS_REST).replace(/\/+$/, "");
  const rpcUrl = (opts?.rpcUrl ?? DEFAULT_COSMOS_RPC).replace(/\/+$/, "");
  const cosmosChainId = opts?.cosmosChainId ?? DEFAULT_CHAIN_ID;
  const outPath = opts?.outPath ?? path.join(process.cwd(), "deployments", "comet-checkpoint.json");

  // Source 1: Cosmos REST latest (or specific height) block
  const restBlockPath = opts?.height
    ? `/cosmos/base/tendermint/v1beta1/blocks/${opts.height}`
    : `/cosmos/base/tendermint/v1beta1/blocks/latest`;
  const restResp = await fetchJson<{
    block_id?: { hash?: string };
    block?: { header?: { chain_id?: string; height?: string; validators_hash?: string } };
  }>(`${restUrl}${restBlockPath}`);

  const targetHeight = opts?.height ?? Number(restResp.block?.header?.height);
  if (!Number.isInteger(targetHeight) || targetHeight <= 0) {
    throw new Error(`Invalid Cosmos block height from REST: ${restResp.block?.header?.height}`);
  }
  if (restResp.block?.header?.chain_id !== cosmosChainId) {
    throw new Error(
      `Cosmos chain_id mismatch from REST: expected ${cosmosChainId}, got ${restResp.block?.header?.chain_id}`
    );
  }

  // Source 2: CometBFT RPC commit + full validator set at exact height
  const rpcCommitResp = await fetchJson<{ result?: CometSignedCommitResponse }>(
    `${rpcUrl}/commit?height=${targetHeight}`
  );
  const signedHeader = rpcCommitResp.result;
  if (!signedHeader?.signed_header?.header || !signedHeader?.signed_header?.commit) {
    throw new Error(`Missing signed_header from CometBFT RPC at height ${targetHeight}`);
  }
  if (signedHeader.signed_header.header.chain_id !== cosmosChainId) {
    throw new Error(
      `Cosmos chain_id mismatch from RPC: expected ${cosmosChainId}, got ${signedHeader.signed_header.header.chain_id}`
    );
  }

  // Cross-check REST vs RPC block_id hash (REST returns base64, RPC returns uppercase hex)
  const restBlockHashHex = restResp.block_id?.hash
    ? Buffer.from(restResp.block_id.hash, "base64").toString("hex").toLowerCase()
    : "";
  const rpcBlockHashHex = normalizeHexHash(signedHeader.signed_header.commit.block_id.hash);
  if (restBlockHashHex && restBlockHashHex !== rpcBlockHashHex) {
    throw new Error(
      `Two-source CometBFT block hash mismatch at height ${targetHeight}: REST=${restBlockHashHex} vs RPC=${rpcBlockHashHex}`
    );
  }

  const validators = await fetchAllValidatorsRpc(rpcUrl, targetHeight);
  if (validators.length === 0) {
    throw new Error(`Empty validator set returned by RPC at height ${targetHeight}`);
  }

  const checkpoint: TrustedCometCheckpointInput = {
    cosmosChainId,
    trustedHeight: targetHeight,
    trustedBlockHash: "0x" + rpcBlockHashHex,
    trustedValidatorsHash: "0x" + normalizeHexHash(signedHeader.signed_header.header.validators_hash),
    signedHeader,
    validators
  };

  // Verify Ed25519 >2/3 quorum & validators_hash locally before writing
  verifyAndBuildTrustedCheckpoint(checkpoint, {
    chainId: 9800,
    settlerAddress: "0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0",
    cosmosChainId
  });

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(checkpoint, null, 2) + "\n", "utf8");
  return { outPath, checkpoint };
}

if (require.main === module) {
  const heightArgIdx = process.argv.indexOf("--height");
  const height = heightArgIdx !== -1 ? Number(process.argv[heightArgIdx + 1]) : undefined;
  pinCometCheckpoint({ height })
    .then(({ outPath, checkpoint }) => {
      console.log(`[PASS] Pinned two-source verified CometBFT checkpoint:`);
      console.log(`  Chain ID        : ${checkpoint.cosmosChainId}`);
      console.log(`  Trusted Height  : ${checkpoint.trustedHeight}`);
      console.log(`  Block Hash      : ${checkpoint.trustedBlockHash}`);
      console.log(`  Validators      : ${checkpoint.validators.length}`);
      console.log(`  Output File     : ${outPath}`);
    })
    .catch((err) => {
      console.error("[FAIL] CometBFT checkpoint pinning failed:", err?.message ?? err);
      process.exit(1);
    });
}
