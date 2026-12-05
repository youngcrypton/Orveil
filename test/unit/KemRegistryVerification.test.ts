import { expect } from "chai";
import { ethers } from "ethers";
import * as crypto from "crypto";
import {
  validateQoreChainKemRecord,
  verifyKemFingerprintAgainstSettler,
  createVerifiedKemContext,
  sealOrder,
  generateKemKeypair,
  QoreChainKemKeyResponse,
  ML_KEM_1024_PUBLIC_KEY_SIZE,
  OrderParams
} from "../../client/orderClient";

describe("Stage 3: Client-Side KEM Registry & Fingerprint Verification Test Suite", function () {
  const dummySequencer = "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561";
  const validKeypair = generateKemKeypair();
  const validKemPubKeyHex = "0x" + Buffer.from(validKeypair.publicKey).toString("hex");
  const validKemPubKeyBase64 = Buffer.from(validKeypair.publicKey).toString("base64");
  const validFingerprint = ethers.keccak256(validKeypair.publicKey);

  describe("1. QoreChain REST KEM Record Validation (/qorechain/pqc/v1/kem/{address})", function () {
    it("should parse and validate valid hex-encoded KEM record", function () {
      const resp: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: dummySequencer,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: validKemPubKeyHex,
          registered_height: "10500000"
        }
      };

      const extracted = validateQoreChainKemRecord(resp, dummySequencer);
      expect(extracted.length).to.equal(ML_KEM_1024_PUBLIC_KEY_SIZE);
      expect(ethers.hexlify(extracted)).to.equal(validKemPubKeyHex.toLowerCase());
    });

    it("should parse and validate live Diana lowercase algorithm_name 'mlkem1024' with algorithm_id 2 and 1,568-byte key", function () {
      const resp: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: dummySequencer,
          algorithm_id: 2,
          algorithm_name: "mlkem1024",
          public_key: validKemPubKeyBase64,
          registered_height: "10862400"
        }
      };

      const extracted = validateQoreChainKemRecord(resp, dummySequencer);
      expect(extracted.length).to.equal(ML_KEM_1024_PUBLIC_KEY_SIZE);
      expect(ethers.hexlify(extracted)).to.equal(validKemPubKeyHex.toLowerCase());
    });

    it("should parse and validate valid base64-encoded KEM record", function () {
      const resp: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: dummySequencer,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: validKemPubKeyBase64,
          registered_height: "10500000"
        }
      };

      const extracted = validateQoreChainKemRecord(resp, dummySequencer);
      expect(extracted.length).to.equal(ML_KEM_1024_PUBLIC_KEY_SIZE);
      expect(ethers.hexlify(extracted)).to.equal(validKemPubKeyHex.toLowerCase());
    });

    it("should throw if response indicates key not found", function () {
      const resp: QoreChainKemKeyResponse = {
        found: false
      };
      expect(() => validateQoreChainKemRecord(resp, dummySequencer)).to.throw("KEM key not found");
    });

    it("should throw if key address does not match expected sequencer address", function () {
      const resp: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: "0x0000000000000000000000000000000000001234",
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: validKemPubKeyHex
        }
      };
      expect(() => validateQoreChainKemRecord(resp, dummySequencer)).to.throw("KEM key address mismatch");
    });

    it("should throw if algorithm_id is not 2", function () {
      const resp: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: dummySequencer,
          algorithm_id: 1, // 1 is ML-DSA, not ML-KEM
          algorithm_name: "ML-KEM-1024",
          public_key: validKemPubKeyHex
        }
      };
      expect(() => validateQoreChainKemRecord(resp, dummySequencer)).to.throw("Invalid KEM algorithm ID");
    });

    it("should throw if algorithm_name is not ML-KEM-1024", function () {
      const resp: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: dummySequencer,
          algorithm_id: 2,
          algorithm_name: "KYBER-768",
          public_key: validKemPubKeyHex
        }
      };
      expect(() => validateQoreChainKemRecord(resp, dummySequencer)).to.throw("Invalid KEM algorithm name");
    });

    it("should throw if decoded public key length is not exactly 1,568 bytes", function () {
      const resp: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: dummySequencer,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: "0x12345678" // Short key
        }
      };
      expect(() => validateQoreChainKemRecord(resp, dummySequencer)).to.throw("Invalid KEM public key length");
    });
  });

  describe("2. On-Chain Fingerprint Binding (verifyKemFingerprintAgainstSettler)", function () {
    it("should return true when computed fingerprint matches on-chain commitment", function () {
      const result = verifyKemFingerprintAgainstSettler(validKeypair.publicKey, validFingerprint);
      expect(result).to.be.true;
    });

    it("should throw when public key fingerprint does not match on-chain commitment", function () {
      const tamperedKey = new Uint8Array(validKeypair.publicKey);
      tamperedKey[0] ^= 0xff; // Flip bits
      expect(() => verifyKemFingerprintAgainstSettler(tamperedKey, validFingerprint)).to.throw(
        "KEM key fingerprint mismatch"
      );
    });
  });

  describe("3. Order Sealing with Contract Fingerprint Binding", function () {
    const sampleOrder: OrderParams = {
      trader: "0x1111111111111111111111111111111111111111",
      baseToken: "0x2222222222222222222222222222222222222222",
      quoteToken: "0x3333333333333333333333333333333333333333",
      side: "BUY",
      amount: ethers.parseEther("10.0"),
      limitPrice: ethers.parseEther("1.5"),
      orderNonce: 1,
      expiryBlock: 10600000,
      epochId: 10,
      sigType: "ECDSA",
      signature: "0x" + "aa".repeat(65)
    };

    it("should successfully seal order with valid VerifiedKemContext", function () {
      const resp: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: dummySequencer,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: validKemPubKeyHex
        }
      };
      const context = createVerifiedKemContext({
        registryResponse: resp,
        expectedSequencerAddress: dummySequencer,
        contractKemKeyHash: validFingerprint,
        isRotationPaused: false
      });

      const envelope = sealOrder(
        sampleOrder,
        context,
        10,
        9800,
        "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44"
      );

      expect(envelope.kemKeyFingerprint).to.equal(validFingerprint);
      expect(envelope.epochId).to.equal(10);
    });

    it("should reject sealing order when raw public key and hash are passed", function () {
      const fakeFingerprint = ethers.keccak256(Buffer.from("unauthorized-key"));

      expect(() =>
        (sealOrder as any)(
          sampleOrder,
          validKeypair.publicKey,
          10,
          9800,
          "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44",
          fakeFingerprint
        )
      ).to.throw("sealOrder: invalid VerifiedKemContext");
    });

    it("should reject sealing order when unbranded or forged object is passed", function () {
      const fakeContext = {
        sequencerAddress: dummySequencer,
        sequencerKemPubKey: validKeypair.publicKey,
        contractKemKeyHash: validFingerprint,
        isRotationPaused: false,
        verifiedAtTimestamp: Date.now()
      };

      expect(() =>
        sealOrder(
          sampleOrder,
          fakeContext as any,
          10,
          9800,
          "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44"
        )
      ).to.throw("sealOrder: invalid VerifiedKemContext");
    });
  });
});
