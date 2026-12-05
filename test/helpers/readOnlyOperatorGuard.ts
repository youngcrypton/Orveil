import { expect } from "chai";
import { ethers } from "ethers";
import * as fs from "fs";
import * as path from "path";
import * as crypto from "crypto";
import { BatchSequencer, SequencerKeypair } from "../../sequencer/batchSequencer";
import { generateKemKeypair, KemKeypair } from "../../client/orderClient";

const SENSITIVE_ENV_KEYS = [
  "DEPLOYER_PRIVATE_KEY",
  "OREVEIL_CHALLENGER_PRIVATE_KEY",
  "PRIVATE_KEY"
] as const;

const BLOCKED_RPC_METHODS = new Set<string>([
  "eth_sendTransaction",
  "eth_sendRawTransaction",
  "eth_sign",
  "eth_signTransaction",
  "personal_sign",
  "eth_signTypedData",
  "eth_signTypedData_v3",
  "eth_signTypedData_v4"
]);

export interface EnvSnapshot {
  restore(): void;
}

/**
 * Scrubs signing private keys from process.env during read-only tests so no helper can
 * accidentally construct a live transaction signer or challenger from ambient config.
 */
export function scrubSigningEnvVars(): EnvSnapshot {
  const saved = new Map<string, string | undefined>();
  for (const key of SENSITIVE_ENV_KEYS) {
    saved.set(key, process.env[key]);
    delete process.env[key];
  }
  return {
    restore() {
      for (const [key, val] of saved.entries()) {
        if (val === undefined) {
          delete process.env[key];
        } else {
          process.env[key] = val;
        }
      }
    }
  };
}

/**
 * Wraps any ethers Provider in a strict read-only Proxy that denies transaction broadcast
 * and signing RPC methods while permitting read queries, eth_call / staticCall, and estimateGas.
 */
export function createReadOnlyGuardProvider<T extends object>(inner: T): T {
  const block = (action: string): never => {
    throw new Error(
      `READONLY_OPERATOR_GUARD: "${action}" is forbidden inside read-only operator/unit tests.`
    );
  };

  return new Proxy(inner, {
    get(target, prop, receiver) {
      if (prop === "broadcastTransaction" || prop === "sendTransaction") {
        return async () => block(String(prop));
      }
      if (prop === "getSigner") {
        return async () => block("getSigner");
      }
      if (prop === "send") {
        const origSend = Reflect.get(target, prop, target);
        return async (method: string, params: unknown[]) => {
          if (BLOCKED_RPC_METHODS.has(method)) {
            return block(`provider.send(${method})`);
          }
          if (typeof origSend === "function") {
            return origSend.call(target, method, params);
          }
          return block(`provider.send(${method}) [unimplemented]`);
        };
      }
      const value = Reflect.get(target, prop, receiver);
      return typeof value === "function" ? value.bind(target) : value;
    }
  });
}

/**
 * Installs Mocha suite hooks that scrub live signing env vars for the lifetime of a read-only describe block.
 */
export function installReadOnlyEnvGuard(): void {
  let snapshot: EnvSnapshot | undefined;
  before(function () {
    snapshot = scrubSigningEnvVars();
  });
  beforeEach(function () {
    for (const key of SENSITIVE_ENV_KEYS) {
      delete process.env[key];
    }
  });
  after(function () {
    snapshot?.restore();
  });
}

export interface EphemeralV2KeyFixtures {
  dsaKeyPath: string;
  kemKeyPath: string;
  dsaKeypair: SequencerKeypair;
  kemKeypair: KemKeypair;
  dsaPublicKeyHash: string;
  kemKeyHash: string;
}

/**
 * Writes disposable ML-DSA-87 and ML-KEM-1024 keypairs to temp files for key-free tests.
 */
export function createEphemeralV2KeyFixtures(
  tmpDir: string,
  label = "ephemeral"
): EphemeralV2KeyFixtures {
  fs.mkdirSync(tmpDir, { recursive: true });
  const seed = ethers.getBytes(
    ethers.keccak256(ethers.toUtf8Bytes(`oreveil-test-dsa-${label}`))
  );
  const dsaKeypair = BatchSequencer.generateKeypair(seed);
  const kemKeypair = generateKemKeypair();
  const dsaPublicKeyHash = ethers.keccak256(dsaKeypair.publicKey).toLowerCase();
  const kemKeyHash = ethers.keccak256(kemKeypair.publicKey).toLowerCase();

  const dsaKeyPath = path.join(tmpDir, `${label}-pqc-key.json`);
  const kemKeyPath = path.join(tmpDir, `${label}-kem-key.json`);

  fs.writeFileSync(
    dsaKeyPath,
    JSON.stringify({
      publicKey: ethers.hexlify(dsaKeypair.publicKey),
      secretKey: ethers.hexlify(dsaKeypair.secretKey)
    }),
    "utf8"
  );
  fs.writeFileSync(
    kemKeyPath,
    JSON.stringify({
      publicKey: ethers.hexlify(kemKeypair.publicKey),
      secretKey: ethers.hexlify(kemKeypair.secretKey)
    }),
    "utf8"
  );

  return {
    dsaKeyPath,
    kemKeyPath,
    dsaKeypair,
    kemKeypair,
    dsaPublicKeyHash,
    kemKeyHash
  };
}

/**
 * Self-check helper verifying a read-only provider rejects transaction broadcast/signing.
 */
export async function assertProviderRejectsBroadcast(provider: ethers.Provider): Promise<void> {
  let denied = false;
  try {
    await provider.broadcastTransaction("0x00");
  } catch (err: any) {
    denied = String(err?.message ?? err).includes("READONLY_OPERATOR_GUARD");
  }
  expect(denied, "Read-only guard must block broadcastTransaction").to.be.true;

  let sendDenied = false;
  try {
    await (provider as any).send("eth_sendRawTransaction", ["0x00"]);
  } catch (err: any) {
    sendDenied = String(err?.message ?? err).includes("READONLY_OPERATOR_GUARD");
  }
  expect(sendDenied, "Read-only guard must block eth_sendRawTransaction").to.be.true;
}
