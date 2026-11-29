import * as crypto from "crypto";
import { ethers } from "ethers";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { validateKemPublicKey, KEM_ALGORITHM_ML_KEM_1024 } from "@qorechain/sdk";
import {
  computeEnvelopeAad,
  PROTOCOL_VERSION,
  DEFAULT_CHAIN_ID,
  DEFAULT_SETTLER_ADDRESS,
  SealedOrderEnvelope
} from "../../client/orderClient";

/**
 * Isolated low-level raw payload encryption helper for unit tests and cryptographic benchmarks ONLY.
 * Located in test/helpers to guarantee it is NEVER exposed through the production client API.
 */
export function sealRawPayloadForTesting(
  payload: Buffer,
  sequencerKemPubKey: Uint8Array,
  epochId: number,
  chainId = DEFAULT_CHAIN_ID,
  settlerAddress = DEFAULT_SETTLER_ADDRESS
): SealedOrderEnvelope {
  validateKemPublicKey(sequencerKemPubKey, KEM_ALGORITHM_ML_KEM_1024);

  const { cipherText: kemCiphertext, sharedSecret } = ml_kem1024.encapsulate(sequencerKemPubKey);
  const kemKeyFingerprint = ethers.keccak256(sequencerKemPubKey);

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", Buffer.from(sharedSecret), iv);
  const aad = computeEnvelopeAad(PROTOCOL_VERSION, chainId, epochId, settlerAddress, kemKeyFingerprint);
  cipher.setAAD(aad);

  const encrypted = Buffer.concat([cipher.update(payload), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    protocolVersion: PROTOCOL_VERSION,
    chainId,
    settlerAddress: ethers.getAddress(settlerAddress),
    epochId,
    kemCiphertext: "0x" + Buffer.from(kemCiphertext).toString("hex"),
    kemKeyFingerprint,
    iv: "0x" + iv.toString("hex"),
    authTag: "0x" + authTag.toString("hex"),
    encryptedPayload: "0x" + encrypted.toString("hex")
  };
}
