import { expect } from "chai";
import * as crypto from "crypto";
import { ethers } from "ethers";
import * as orderClientModule from "../../client/orderClient";
import {
  generateKemKeypair,
  sealOrder,
  unsealOrder,
  computeEnvelopeAad,
  encodeOrderBinary,
  decodeOrderBinary,
  computeOrderDigest,
  computePqOrderDigest,
  signOrderEIP712,
  signOrderMLDSA,
  verifyOrderSignature,
  createVerifiedKemContext,
  resolveVerifiedKemContext,
  KemVerificationProvider,
  checkKemRotationTransition,
  DEFAULT_MAX_CONTEXT_AGE_MS,
  SequencerKemKeyRing,
  VerifiedKemContext,
  QoreChainKemKeyResponse,
  OrderParams,
  AuthenticatedOrder,
  SealedOrderEnvelope,
  PROTOCOL_VERSION,
  DEFAULT_CHAIN_ID,
  DEFAULT_SETTLER_ADDRESS,
  CANONICAL_ORDER_BINARY_LENGTH,
  ML_KEM_1024_CIPHERTEXT_SIZE,
  ML_KEM_1024_SHARED_SECRET_SIZE,
  ML_KEM_1024_SECRET_KEY_SIZE
} from "../../client/orderClient";
import { sealRawPayloadForTesting } from "../helpers/testCryptoUtils";
import {
  validateKemPublicKey,
  AlgorithmMLKEM1024,
  KEM_ALGORITHM_ML_KEM_1024,
  ML_KEM_1024_PUBLIC_KEY_SIZE,
  msg
} from "@qorechain/sdk";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import {
  pqKeyFromSeed,
  ML_DSA_87_SEED_LENGTH,
  ML_DSA_87_PUBLIC_KEY_LENGTH,
  ML_DSA_87_SECRET_KEY_LENGTH,
  ML_DSA_87_SIGNATURE_LENGTH
} from "@qorechain/qoresign";

describe("Stage 2: Client Order Authentication, Confidentiality & NIST FIPS Invariants", function () {
  let sequencerKeypair: { publicKey: Uint8Array; secretKey: Uint8Array };
  let traderWallet: ethers.HDNodeWallet;
  let traderAddress: string;
  let traderMldsaKeypair: { publicKey: Uint8Array; secretKey: Uint8Array };
  let sequencerKemFingerprint: string;
  let validKemContext: VerifiedKemContext;

  function sealOrderWithValidKey(
    order: OrderParams,
    epochId: number,
    chainId = DEFAULT_CHAIN_ID,
    settlerAddress = DEFAULT_SETTLER_ADDRESS
  ): SealedOrderEnvelope {
    return sealOrder(order, validKemContext, epochId, chainId, settlerAddress);
  }

  const mockNativeQor = "0x0000000000000000000000000000000000000000";
  const mockFusd = "0x1111111111111111111111111111111111111111";
  const mockFeth = "0x2222222222222222222222222222222222222222";
  const mockFbtc = "0x3333333333333333333333333333333333333333";

  before(function () {
    sequencerKeypair = generateKemKeypair();
    sequencerKemFingerprint = ethers.keccak256(sequencerKeypair.publicKey);
    traderWallet = ethers.Wallet.createRandom();
    traderAddress = traderWallet.address;

    const mldsaSeed = crypto.randomBytes(ML_DSA_87_SEED_LENGTH);
    traderMldsaKeypair = pqKeyFromSeed(mldsaSeed);

    const validResponse: QoreChainKemKeyResponse = {
      found: true,
      key: {
        address: "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561",
        algorithm_id: 2,
        algorithm_name: "ML-KEM-1024",
        public_key: Buffer.from(sequencerKeypair.publicKey).toString("base64")
      }
    };
    validKemContext = createVerifiedKemContext({
      registryResponse: validResponse,
      expectedSequencerAddress: "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561",
      contractKemKeyHash: sequencerKemFingerprint,
      isRotationPaused: false
    });
  });

  // =========================================================================
  // Layer 1: NIST FIPS 203 Mathematical & Dimensional Invariants (ML-KEM-1024)
  // =========================================================================
  describe("Layer 1: NIST FIPS 203 Mathematical & Dimensional Invariants (ML-KEM-1024)", function () {
    it("should generate ML-KEM-1024 public key of strictly 1,568 bytes", function () {
      expect(sequencerKeypair.publicKey.length).to.equal(ML_KEM_1024_PUBLIC_KEY_SIZE);
    });

    it("should generate ML-KEM-1024 secret key of strictly 3,168 bytes", function () {
      expect(sequencerKeypair.secretKey.length).to.equal(ML_KEM_1024_SECRET_KEY_SIZE);
    });

    it("should deterministically generate keypair from a 64-byte seed", function () {
      const seed = new Uint8Array(64).fill(42);
      const k1 = generateKemKeypair(seed);
      const k2 = generateKemKeypair(seed);
      expect(Buffer.from(k1.publicKey).equals(Buffer.from(k2.publicKey))).to.be.true;
      expect(Buffer.from(k1.secretKey).equals(Buffer.from(k2.secretKey))).to.be.true;
    });

    it("should revert keypair generation if seed is not 64 bytes", function () {
      const invalidSeed = new Uint8Array(32);
      expect(() => generateKemKeypair(invalidSeed)).to.throw("seed must be 64 bytes");
    });

    it("should encapsulate a 1,568-byte ciphertext and derive 32-byte shared secret", function () {
      const { cipherText, sharedSecret } = ml_kem1024.encapsulate(sequencerKeypair.publicKey);
      expect(cipherText.length).to.equal(ML_KEM_1024_CIPHERTEXT_SIZE);
      expect(sharedSecret.length).to.equal(ML_KEM_1024_SHARED_SECRET_SIZE);

      const decapsulated = ml_kem1024.decapsulate(cipherText, sequencerKeypair.secretKey);
      expect(Buffer.from(decapsulated).equals(Buffer.from(sharedSecret))).to.be.true;
    });

    it("should validate valid public keys using @qorechain/sdk validateKemPublicKey", function () {
      expect(() => validateKemPublicKey(sequencerKeypair.publicKey, KEM_ALGORITHM_ML_KEM_1024)).to.not.throw();
    });

    it("should reject degenerate all-zero public keys", function () {
      const zeroKey = new Uint8Array(ML_KEM_1024_PUBLIC_KEY_SIZE).fill(0);
      expect(() => validateKemPublicKey(zeroKey, KEM_ALGORITHM_ML_KEM_1024)).to.throw(
        "public key's t_hat is all zero"
      );
    });

    it("should reject public keys with invalid length", function () {
      const shortKey = new Uint8Array(1567);
      expect(() => validateKemPublicKey(shortKey, KEM_ALGORITHM_ML_KEM_1024)).to.throw(
        "an ML-KEM-1024 public key is 1568 bytes, got 1567"
      );
    });
  });

  // =========================================================================
  // Layer 2: Canonical 118-Byte Binary Order Encoding & Decoding
  // =========================================================================
  describe("Layer 2: Canonical 118-Byte Binary Order Encoding & Decoding", function () {
    const rawOrder: OrderParams = {
      trader: "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561",
      baseToken: mockNativeQor,
      quoteToken: mockFusd,
      side: "BUY",
      amount: 15_000_000_000_000_000_000n, // 15 tokens
      limitPrice: 2_500_000_000_000_000_000n, // 2.5 price
      orderNonce: 101,
      expiryBlock: 10500000,
      epochId: 77,
      sigType: "MLDSA"
    };

    it("should encode an order to strictly 118 packed binary bytes", function () {
      const buf = encodeOrderBinary(rawOrder);
      expect(buf.length).to.equal(CANONICAL_ORDER_BINARY_LENGTH);
      expect(CANONICAL_ORDER_BINARY_LENGTH).to.equal(118);
    });

    it("should decode 118 binary bytes back to OrderParams with exact field equality", function () {
      const buf = encodeOrderBinary(rawOrder);
      const decoded = decodeOrderBinary(buf);

      expect(decoded.trader.toLowerCase()).to.equal(rawOrder.trader.toLowerCase());
      expect(decoded.baseToken.toLowerCase()).to.equal(rawOrder.baseToken.toLowerCase());
      expect(decoded.quoteToken.toLowerCase()).to.equal(rawOrder.quoteToken.toLowerCase());
      expect(decoded.side).to.equal("BUY");
      expect(decoded.amount).to.equal(rawOrder.amount);
      expect(decoded.limitPrice).to.equal(rawOrder.limitPrice);
      expect(decoded.orderNonce).to.equal(101);
      expect(decoded.expiryBlock).to.equal(10500000);
      expect(decoded.epochId).to.equal(77);
      expect(decoded.sigType).to.equal("MLDSA");
    });

    it("should verify exact byte layout and field offsets in 118-byte buffer", function () {
      const buf = encodeOrderBinary(rawOrder);

      // [0..20]: trader address
      const traderHex = "0x" + buf.subarray(0, 20).toString("hex");
      expect(ethers.getAddress(traderHex)).to.equal(ethers.getAddress(rawOrder.trader));

      // [20..40]: baseToken address
      const baseHex = "0x" + buf.subarray(20, 40).toString("hex");
      expect(ethers.getAddress(baseHex)).to.equal(ethers.getAddress(rawOrder.baseToken));

      // [40..60]: quoteToken address
      const quoteHex = "0x" + buf.subarray(40, 60).toString("hex");
      expect(ethers.getAddress(quoteHex)).to.equal(ethers.getAddress(rawOrder.quoteToken));

      // [60]: side (0 = BUY, 1 = SELL)
      expect(buf[60]).to.equal(0);

      // [61..77]: amount (16 bytes uint128 BE)
      const amount = BigInt("0x" + buf.subarray(61, 77).toString("hex"));
      expect(amount).to.equal(rawOrder.amount);

      // [77..93]: limitPrice (16 bytes uint128 BE)
      const price = BigInt("0x" + buf.subarray(77, 93).toString("hex"));
      expect(price).to.equal(rawOrder.limitPrice);

      // [93..101]: orderNonce (8 bytes uint64 BE)
      expect(Number(buf.readBigUInt64BE(93))).to.equal(101);

      // [101..109]: expiryBlock (8 bytes uint64 BE)
      expect(Number(buf.readBigUInt64BE(101))).to.equal(10500000);

      // [109..117]: epochId (8 bytes uint64 BE)
      expect(Number(buf.readBigUInt64BE(109))).to.equal(77);

      // [117]: sigType (0 = ECDSA, 1 = MLDSA)
      expect(buf[117]).to.equal(1);
    });

    it("should reject decoding buffers of invalid length", function () {
      const shortBuf = Buffer.alloc(117);
      expect(() => decodeOrderBinary(shortBuf)).to.throw("expected 118 bytes, got 117");

      const longBuf = Buffer.alloc(119);
      expect(() => decodeOrderBinary(longBuf)).to.throw("expected 118 bytes, got 119");
    });
  });

  // =========================================================================
  // Layer 3: EIP-712 Domain Separator & Order Digest Generation
  // =========================================================================
  describe("Layer 3: EIP-712 Domain Separator & Order Digest Generation", function () {
    const sampleOrder: OrderParams = {
      trader: "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561",
      baseToken: mockNativeQor,
      quoteToken: mockFusd,
      side: "BUY",
      amount: 10_000_000_000n,
      limitPrice: 1_250_000_000_000_000_000n,
      orderNonce: 1,
      expiryBlock: 10400000,
      epochId: 50,
      sigType: "ECDSA"
    };

    it("should compute deterministic 32-byte EIP-712 order digest", function () {
      const digest1 = computeOrderDigest(sampleOrder);
      const digest2 = computeOrderDigest(sampleOrder);
      expect(digest1).to.equal(digest2);
      expect(ethers.isHexString(digest1, 32)).to.be.true;
    });

    it("should produce a different digest when any field is altered", function () {
      const baseline = computeOrderDigest(sampleOrder);

      const alteredAmount = computeOrderDigest({ ...sampleOrder, amount: sampleOrder.amount + 1n });
      expect(alteredAmount).to.not.equal(baseline);

      const alteredPrice = computeOrderDigest({ ...sampleOrder, limitPrice: sampleOrder.limitPrice + 1n });
      expect(alteredPrice).to.not.equal(baseline);

      const alteredSide = computeOrderDigest({ ...sampleOrder, side: "SELL" });
      expect(alteredSide).to.not.equal(baseline);

      const alteredNonce = computeOrderDigest({ ...sampleOrder, orderNonce: 2 });
      expect(alteredNonce).to.not.equal(baseline);

      const alteredExpiry = computeOrderDigest({ ...sampleOrder, expiryBlock: 10400001 });
      expect(alteredExpiry).to.not.equal(baseline);

      const alteredEpoch = computeOrderDigest({ ...sampleOrder, epochId: 51 });
      expect(alteredEpoch).to.not.equal(baseline);

      const alteredSigType = computeOrderDigest({ ...sampleOrder, sigType: "MLDSA" });
      expect(alteredSigType).to.not.equal(baseline);
    });

    it("should compute canonical ML-DSA-87 prefix digest via computePqOrderDigest", function () {
      const eip712Digest = computeOrderDigest(sampleOrder);
      const pqDigest = computePqOrderDigest(eip712Digest);
      expect(pqDigest.length).to.equal(32);

      // Verify deterministic SHA256 of prefix + digest
      const expectedCombined = Buffer.concat([
        Buffer.from("\x19OreVeil Order:\n32", "utf8"),
        Buffer.from(eip712Digest.replace("0x", ""), "hex")
      ]);
      const expectedHash = crypto.createHash("sha256").update(expectedCombined).digest();
      expect(Buffer.from(pqDigest).equals(expectedHash)).to.be.true;
    });
  });

  // =========================================================================
  // Layer 4: Classical ECDSA Order Authentication
  // =========================================================================
  describe("Layer 4: Classical ECDSA Order Authentication", function () {
    let order: OrderParams;

    beforeEach(function () {
      order = {
        trader: traderAddress,
        baseToken: mockNativeQor,
        quoteToken: mockFusd,
        side: "BUY",
        amount: 5_000_000_000_000_000_000n, // 5 QOR
        limitPrice: 2_000_000_000_000_000_000n, // 2 fUSD
        orderNonce: 12,
        expiryBlock: 10600000,
        epochId: 88,
        sigType: "ECDSA"
      };
    });

    it("should sign order using EIP-712 secp256k1 and verify successfully", async function () {
      const signed = await signOrderEIP712(order, traderWallet);
      expect(signed.sigType).to.equal("ECDSA");
      expect(signed.signature).to.be.a("string");
      expect(signed.signature.startsWith("0x")).to.be.true;

      const isValid = verifyOrderSignature(signed);
      expect(isValid).to.be.true;
    });

    it("should reject ECDSA signature if signed by Bob but order.trader claims Alice", async function () {
      const bobWallet = ethers.Wallet.createRandom();
      // Bob signs order where trader is Alice
      const signedByBob = await signOrderEIP712(order, bobWallet);

      // trader is still Alice, but signature was made by Bob
      const isValid = verifyOrderSignature(signedByBob);
      expect(isValid).to.be.false;
    });

    it("should reject signature if amount is tampered after signing", async function () {
      const signed = await signOrderEIP712(order, traderWallet);
      const tampered: AuthenticatedOrder = {
        ...signed,
        amount: signed.amount + 10_000_000_000_000_000_000n
      };
      expect(verifyOrderSignature(tampered)).to.be.false;
    });

    it("should reject signature if limitPrice is tampered after signing", async function () {
      const signed = await signOrderEIP712(order, traderWallet);
      const tampered: AuthenticatedOrder = {
        ...signed,
        limitPrice: signed.limitPrice / 2n
      };
      expect(verifyOrderSignature(tampered)).to.be.false;
    });

    it("should reject signature if orderNonce is tampered after signing", async function () {
      const signed = await signOrderEIP712(order, traderWallet);
      const tampered: AuthenticatedOrder = {
        ...signed,
        orderNonce: BigInt(signed.orderNonce ?? 0) + 1n
      };
      expect(verifyOrderSignature(tampered)).to.be.false;
    });

    it("should reject signature if side is flipped after signing", async function () {
      const signed = await signOrderEIP712(order, traderWallet);
      const tampered: AuthenticatedOrder = {
        ...signed,
        side: "SELL"
      };
      expect(verifyOrderSignature(tampered)).to.be.false;
    });
  });

  // =========================================================================
  // Layer 5: Post-Quantum NIST FIPS 204 ML-DSA-87 Order Authentication
  // =========================================================================
  describe("Layer 5: Post-Quantum NIST FIPS 204 ML-DSA-87 Order Authentication", function () {
    let order: OrderParams;

    beforeEach(function () {
      order = {
        trader: traderAddress,
        baseToken: mockNativeQor,
        quoteToken: mockFusd,
        side: "SELL",
        amount: 25_000_000_000_000_000_000n, // 25 QOR
        limitPrice: 3_100_000_000_000_000_000n, // 3.1 fUSD
        orderNonce: 55,
        expiryBlock: 10700000,
        epochId: 99,
        sigType: "MLDSA"
      };
    });

    it("should sign order using ML-DSA-87 producing strictly 4,627-byte signature", function () {
      const signed = signOrderMLDSA(order, traderMldsaKeypair.secretKey);
      expect(signed.sigType).to.equal("MLDSA");
      expect(signed.signature.startsWith("0x")).to.be.true;

      const rawSig = Buffer.from(signed.signature.replace("0x", ""), "hex");
      expect(rawSig.length).to.equal(ML_DSA_87_SIGNATURE_LENGTH);
      expect(ML_DSA_87_SIGNATURE_LENGTH).to.equal(4627);
    });

    it("should verify valid ML-DSA-87 signature using trader's registered public key", function () {
      const signed = signOrderMLDSA(order, traderMldsaKeypair.secretKey);
      const isValid = verifyOrderSignature(
        signed,
        DEFAULT_CHAIN_ID,
        DEFAULT_SETTLER_ADDRESS,
        traderMldsaKeypair.publicKey
      );
      expect(isValid).to.be.true;
    });

    it("should reject ML-DSA-87 signature when verified against a different public key", function () {
      const rogueSeed = crypto.randomBytes(ML_DSA_87_SEED_LENGTH);
      const rogueKeypair = pqKeyFromSeed(rogueSeed);

      const signed = signOrderMLDSA(order, traderMldsaKeypair.secretKey);
      const isValid = verifyOrderSignature(
        signed,
        DEFAULT_CHAIN_ID,
        DEFAULT_SETTLER_ADDRESS,
        rogueKeypair.publicKey
      );
      expect(isValid).to.be.false;
    });

    it("should reject ML-DSA-87 signature if order fields are tampered", function () {
      const signed = signOrderMLDSA(order, traderMldsaKeypair.secretKey);

      const tamperedPrice: AuthenticatedOrder = { ...signed, limitPrice: signed.limitPrice + 1n };
      expect(
        verifyOrderSignature(tamperedPrice, DEFAULT_CHAIN_ID, DEFAULT_SETTLER_ADDRESS, traderMldsaKeypair.publicKey)
      ).to.be.false;

      const tamperedAmount: AuthenticatedOrder = { ...signed, amount: signed.amount - 100n };
      expect(
        verifyOrderSignature(tamperedAmount, DEFAULT_CHAIN_ID, DEFAULT_SETTLER_ADDRESS, traderMldsaKeypair.publicKey)
      ).to.be.false;

      const tamperedSide: AuthenticatedOrder = { ...signed, side: "BUY" };
      expect(
        verifyOrderSignature(tamperedSide, DEFAULT_CHAIN_ID, DEFAULT_SETTLER_ADDRESS, traderMldsaKeypair.publicKey)
      ).to.be.false;
    });

    it("should throw if traderMldsaPubKey is omitted during ML-DSA verification", function () {
      const signed = signOrderMLDSA(order, traderMldsaKeypair.secretKey);
      expect(() => verifyOrderSignature(signed)).to.throw(
        "traderMldsaPubKey required to verify ML-DSA-87 signature"
      );
    });

    it("should return false if traderMldsaPubKey has invalid length", function () {
      const signed = signOrderMLDSA(order, traderMldsaKeypair.secretKey);
      const shortPubKey = new Uint8Array(2591);
      const isValid = verifyOrderSignature(signed, DEFAULT_CHAIN_ID, DEFAULT_SETTLER_ADDRESS, shortPubKey);
      expect(isValid).to.be.false;
    });
  });

  // =========================================================================
  // Layer 6: Mandatory Authentication & Input Validation in sealOrder()
  // =========================================================================
  describe("Layer 6: Mandatory Authentication & Input Validation in sealOrder()", function () {
    const rawOrder: OrderParams = {
      trader: "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561",
      baseToken: mockNativeQor,
      quoteToken: mockFusd,
      side: "BUY",
      amount: 10_000_000_000n,
      limitPrice: 1_250_000_000_000_000_000n,
      orderNonce: 1,
      expiryBlock: 10400000,
      epochId: 100
    };

    it("should strictly reject sealing unsigned order (missing signature and sigType)", function () {
      expect(() => sealOrderWithValidKey(rawOrder, 100)).to.throw(
        "sealOrder: order must be authenticated with signature and sigType before sealing"
      );
    });

    it("should strictly reject sealing order with signature but missing sigType", function () {
      const partial = { ...rawOrder, signature: "0x1234" };
      expect(() => sealOrderWithValidKey(partial, 100)).to.throw(
        "sealOrder: order must be authenticated with signature and sigType before sealing"
      );
    });

    it("should reject sealing an order with non-positive amount or limitPrice", async function () {
      const signed = await signOrderEIP712(rawOrder, traderWallet);

      const invalidAmount = { ...signed, amount: 0n };
      expect(() => sealOrderWithValidKey(invalidAmount, 100)).to.throw(
        "amount must be greater than zero"
      );

      const invalidPrice = { ...signed, limitPrice: 0n };
      expect(() => sealOrderWithValidKey(invalidPrice, 100)).to.throw(
        "limitPrice must be greater than zero"
      );
    });

    it("should reject sealing an order missing orderNonce", async function () {
      const signed = await signOrderEIP712(rawOrder, traderWallet);
      const missingNonce = { ...signed, orderNonce: undefined, nonce: undefined };
      expect(() => sealOrderWithValidKey(missingNonce, 100)).to.throw(
        "sealOrder: orderNonce is required and cannot be omitted"
      );
    });

    it("should reject sealing an order with negative orderNonce", async function () {
      const signed = await signOrderEIP712(rawOrder, traderWallet);
      const negNonce = { ...signed, orderNonce: -1 };
      expect(() => sealOrderWithValidKey(negNonce, 100)).to.throw(
        "sealOrder: orderNonce must be a non-negative integer"
      );
    });

    it("should reject sealing an order with non-positive expiryBlock", async function () {
      const signed = await signOrderEIP712(rawOrder, traderWallet);
      const invalidExpiry = { ...signed, expiryBlock: 0 };
      expect(() => sealOrderWithValidKey(invalidExpiry, 100)).to.throw(
        "sealOrder: expiryBlock must be a positive integer"
      );
    });

    it("should reject sealing an order with invalid or missing epochId", async function () {
      const signed = await signOrderEIP712(rawOrder, traderWallet);
      expect(() => sealOrderWithValidKey(signed, -1)).to.throw(
        "sealOrder: epochId must be a non-negative integer"
      );
      expect(() => sealOrderWithValidKey(signed, undefined as any)).to.throw(
        "sealOrder: epochId must be a non-negative integer"
      );
    });

    it("should allow sealing raw payloads via sealRawPayloadForTesting for low-level cryptographic testing", function () {
      const rawPayload = Buffer.from("arbitrary benchmark payload", "utf8");
      const envelope = sealRawPayloadForTesting(
        rawPayload,
        sequencerKeypair.publicKey,
        100,
        DEFAULT_CHAIN_ID,
        DEFAULT_SETTLER_ADDRESS
      );
      expect(envelope.protocolVersion).to.equal(PROTOCOL_VERSION);
      expect(envelope.kemCiphertext.length).to.equal(2 + ML_KEM_1024_CIPHERTEXT_SIZE * 2);
    });
  });

  // =========================================================================
  // Layer 7: AES-256-GCM Envelope Security, Tamper Defenses & AAD Binding
  // =========================================================================
  describe("Layer 7: AES-256-GCM Envelope Security, Tamper Defenses & AAD Binding", function () {
    let authenticatedOrder: AuthenticatedOrder;

    beforeEach(async function () {
      const baseOrder: OrderParams = {
        trader: traderAddress,
        baseToken: mockNativeQor,
        quoteToken: mockFusd,
        side: "BUY",
        amount: 10_000_000_000n,
        limitPrice: 1_250_000_000_000_000_000n,
        orderNonce: 1,
        expiryBlock: 10400000,
        epochId: 100
      };
      authenticatedOrder = await signOrderEIP712(baseOrder, traderWallet);
    });

    it("should generate unique IV and distinct ciphertext for identical orders (zero IV reuse)", function () {
      const env1 = sealOrderWithValidKey(authenticatedOrder, 100);
      const env2 = sealOrderWithValidKey(authenticatedOrder, 100);

      expect(env1.iv).to.not.equal(env2.iv);
      expect(env1.encryptedPayload).to.not.equal(env2.encryptedPayload);
      expect(env1.kemCiphertext).to.not.equal(env2.kemCiphertext);
    });

    it("should fail unsealing if a single bit is flipped in the encrypted payload", function () {
      const env = sealOrderWithValidKey(authenticatedOrder, 100);
      const payloadBuf = Buffer.from(env.encryptedPayload.replace("0x", ""), "hex");
      payloadBuf[0] ^= 0x01; // flip 1 bit
      const tamperedEnv = { ...env, encryptedPayload: "0x" + payloadBuf.toString("hex") };

      expect(() => unsealOrder(tamperedEnv, sequencerKeypair.secretKey)).to.throw(
        "authentication decryption failed"
      );
    });

    it("should fail unsealing if a bit is flipped in the IV", function () {
      const env = sealOrderWithValidKey(authenticatedOrder, 100);
      const ivBuf = Buffer.from(env.iv.replace("0x", ""), "hex");
      ivBuf[0] ^= 0x01;
      const tamperedEnv = { ...env, iv: "0x" + ivBuf.toString("hex") };

      expect(() => unsealOrder(tamperedEnv, sequencerKeypair.secretKey)).to.throw(
        "authentication decryption failed"
      );
    });

    it("should fail unsealing if a bit is flipped in the GCM authTag", function () {
      const env = sealOrderWithValidKey(authenticatedOrder, 100);
      const tagBuf = Buffer.from(env.authTag.replace("0x", ""), "hex");
      tagBuf[0] ^= 0x01;
      const tamperedEnv = { ...env, authTag: "0x" + tagBuf.toString("hex") };

      expect(() => unsealOrder(tamperedEnv, sequencerKeypair.secretKey)).to.throw(
        "authentication decryption failed"
      );
    });

    it("should reject replaying envelope with a different chainId (AAD mismatch)", function () {
      const env = sealOrderWithValidKey(authenticatedOrder, 100, 9800);
      const crossChainEnv: SealedOrderEnvelope = { ...env, chainId: 1 }; // replay onto Ethereum Mainnet

      expect(() => unsealOrder(crossChainEnv, sequencerKeypair.secretKey)).to.throw(
        "authentication decryption failed"
      );
    });

    it("should reject replaying envelope with a different epochId (AAD mismatch)", function () {
      const env = sealOrderWithValidKey(authenticatedOrder, 100, 9800);
      const nextEpochEnv: SealedOrderEnvelope = { ...env, epochId: 101 }; // replay onto later epoch

      expect(() => unsealOrder(nextEpochEnv, sequencerKeypair.secretKey)).to.throw(
        "authentication decryption failed"
      );
    });

    it("should reject replaying envelope with a different settlerAddress (AAD mismatch)", function () {
      const env = sealOrderWithValidKey(authenticatedOrder, 100, 9800, DEFAULT_SETTLER_ADDRESS);
      const rogueSettlerEnv: SealedOrderEnvelope = {
        ...env,
        settlerAddress: "0x000000000000000000000000000000000000dEaD"
      };

      expect(() => unsealOrder(rogueSettlerEnv, sequencerKeypair.secretKey)).to.throw(
        "authentication decryption failed"
      );
    });

    it("should fail decapsulation if an attacker attempts to unseal using an unauthorized sequencer key", function () {
      const rogueSequencer = generateKemKeypair();
      const envelope = sealOrderWithValidKey(authenticatedOrder, 100);

      expect(() => unsealOrder(envelope, rogueSequencer.secretKey)).to.throw(
        "authentication decryption failed"
      );
    });
  });

  // =========================================================================
  // Layer 8: Multi-Step Sequencer Unsealing Pipeline (Gate 1 -> 2 -> 3)
  // =========================================================================
  describe("Layer 8: Multi-Step Sequencer Unsealing Pipeline (Gate 1 -> 2 -> 3)", function () {
    it("should successfully unseal and verify ECDSA authenticated order through all gates", async function () {
      const baseOrder: OrderParams = {
        trader: traderAddress,
        baseToken: mockNativeQor,
        quoteToken: mockFusd,
        side: "BUY",
        amount: 10_000_000_000n,
        limitPrice: 1_250_000_000_000_000_000n,
        orderNonce: 7,
        expiryBlock: 10450000,
        epochId: 120
      };
      const signed = await signOrderEIP712(baseOrder, traderWallet);
      const envelope = sealOrderWithValidKey(signed, 120);

      // Full 3-gate unsealing
      const unsealed = unsealOrder(envelope, sequencerKeypair.secretKey);
      expect(unsealed.trader.toLowerCase()).to.equal(traderAddress.toLowerCase());
      expect(unsealed.amount).to.equal(baseOrder.amount);
      expect(unsealed.sigType).to.equal("ECDSA");
    });

    it("should successfully unseal and verify ML-DSA authenticated order through all gates", function () {
      const baseOrder: OrderParams = {
        trader: traderAddress,
        baseToken: mockNativeQor,
        quoteToken: mockFusd,
        side: "SELL",
        amount: 8_000_000_000n,
        limitPrice: 2_000_000_000_000_000_000n,
        orderNonce: 8,
        expiryBlock: 10450000,
        epochId: 120
      };
      const signed = signOrderMLDSA(baseOrder, traderMldsaKeypair.secretKey);
      const envelope = sealOrderWithValidKey(signed, 120);

      const unsealed = unsealOrder(envelope, sequencerKeypair.secretKey, {
        traderMldsaPubKey: traderMldsaKeypair.publicKey
      });
      expect(unsealed.trader.toLowerCase()).to.equal(traderAddress.toLowerCase());
      expect(unsealed.amount).to.equal(baseOrder.amount);
      expect(unsealed.sigType).to.equal("MLDSA");
    });

    it("should reject at Gate 3 if unsealed order has an invalid signature", async function () {
      const baseOrder: OrderParams = {
        trader: traderAddress,
        baseToken: mockNativeQor,
        quoteToken: mockFusd,
        side: "BUY",
        amount: 10_000_000_000n,
        limitPrice: 1_250_000_000_000_000_000n,
        orderNonce: 1,
        expiryBlock: 10400000,
        epochId: 100
      };
      const signed = await signOrderEIP712(baseOrder, traderWallet);
      // Corrupt signature
      const corruptedSigned = {
        ...signed,
        signature: "0x" + "00".repeat(65)
      };

      // Seal the corrupted order via sealRawPayloadForTesting
      const payloadObj = {
        ...corruptedSigned,
        amount: corruptedSigned.amount.toString(),
        limitPrice: corruptedSigned.limitPrice.toString()
      };
      const envelope = sealRawPayloadForTesting(
        Buffer.from(JSON.stringify(payloadObj), "utf8"),
        sequencerKeypair.publicKey,
        100,
        DEFAULT_CHAIN_ID,
        DEFAULT_SETTLER_ADDRESS
      );

      // Gate 1 and 2 succeed, but Gate 3 MUST throw signature verification failure
      expect(() => unsealOrder(envelope, sequencerKeypair.secretKey)).to.throw(
        "order signature verification failed"
      );
    });

    it("should enforce expectedSettlerAddress, expectedChainId, and inner/outer epochId parity in unsealOrder", async function () {
      const targetSettler = DEFAULT_SETTLER_ADDRESS;
      const otherSettler = "0x1111111111111111111111111111111111111111";
      const baseOrder: OrderParams = {
        trader: traderAddress,
        baseToken: mockNativeQor,
        quoteToken: mockFusd,
        side: "BUY",
        amount: 10_000_000_000n,
        limitPrice: 1_250_000_000_000_000_000n,
        orderNonce: 77,
        expiryBlock: 10450000,
        epochId: 120
      };
      const signed = await signOrderEIP712(baseOrder, traderWallet, DEFAULT_CHAIN_ID, targetSettler);
      const env = sealOrderWithValidKey(signed, 120, DEFAULT_CHAIN_ID, targetSettler);

      const okOrder = unsealOrder(env, sequencerKeypair.secretKey, {
        expectedChainId: DEFAULT_CHAIN_ID,
        expectedSettlerAddress: targetSettler.toLowerCase()
      });
      expect(okOrder.orderNonce).to.equal(77n);

      expect(() =>
        unsealOrder(env, sequencerKeypair.secretKey, { expectedSettlerAddress: otherSettler })
      ).to.throw("unsealOrder: settlerAddress mismatch");

      expect(() =>
        unsealOrder(env, sequencerKeypair.secretKey, { expectedChainId: 31337 })
      ).to.throw("unsealOrder: chainId mismatch");

      // Inner signed payload has epochId=120 while sealed envelope header + AAD claim epochId=121
      const badEpochPayload = Buffer.from(
        JSON.stringify({
          ...signed,
          amount: signed.amount.toString(),
          limitPrice: signed.limitPrice.toString()
        }),
        "utf8"
      );
      const mismatchedEpochEnv = sealRawPayloadForTesting(
        badEpochPayload,
        sequencerKeypair.publicKey,
        121,
        DEFAULT_CHAIN_ID,
        targetSettler
      );
      expect(() =>
        unsealOrder(mismatchedEpochEnv, sequencerKeypair.secretKey, {
          expectedChainId: DEFAULT_CHAIN_ID,
          expectedSettlerAddress: targetSettler
        })
      ).to.throw("epochId mismatch");
    });
  });

  // =========================================================================
  // Layer 9: Property-Based Fuzzing & High-Precision Roundtrips
  // =========================================================================
  describe("Layer 9: Property-Based Fuzzing & High-Precision Roundtrips", function () {
    it("should handle extreme values up to 10^24 wei with zero precision loss", async function () {
      const largeOrder: OrderParams = {
        trader: traderAddress,
        baseToken: mockFusd,
        quoteToken: mockFbtc,
        side: "BUY",
        amount: 1_000_000_000_000_000_000_000_000n, // 1M tokens in 18 decimals
        limitPrice: 99_999_999_999_999_999_999n,
        orderNonce: 999999,
        expiryBlock: 20000000,
        epochId: 300
      };

      const signed = await signOrderEIP712(largeOrder, traderWallet);
      const envelope = sealOrderWithValidKey(signed, 300);
      const restored = unsealOrder(envelope, sequencerKeypair.secretKey);

      expect(restored.amount).to.equal(largeOrder.amount);
      expect(restored.limitPrice).to.equal(largeOrder.limitPrice);
    });

    it("should successfully execute 100 randomized signed order fuzzing roundtrips", async function () {
      this.timeout(30000); // Allow sufficient time for 100 crypto roundtrips
      const tokens = [mockNativeQor, mockFusd, mockFeth, mockFbtc];
      const sides: ("BUY" | "SELL")[] = ["BUY", "SELL"];

      for (let i = 0; i < 100; i++) {
        const randomOrder: OrderParams = {
          trader: traderAddress,
          baseToken: tokens[i % tokens.length],
          quoteToken: tokens[(i + 1) % tokens.length],
          side: sides[i % 2],
          amount: BigInt(Math.floor(Math.random() * 1_000_000) + 1) * 10n ** 18n,
          limitPrice: BigInt(Math.floor(Math.random() * 500_000) + 1) * 10n ** 14n,
          orderNonce: i + 1,
          expiryBlock: 10400000 + i,
          epochId: i
        };

        let signed: AuthenticatedOrder;
        let traderMldsaPubKey: Uint8Array | undefined;

        if (i % 2 === 0) {
          signed = await signOrderEIP712(randomOrder, traderWallet);
        } else {
          signed = signOrderMLDSA(randomOrder, traderMldsaKeypair.secretKey);
          traderMldsaPubKey = traderMldsaKeypair.publicKey;
        }

        const env = sealOrderWithValidKey(signed, i);
        const restored = unsealOrder(env, sequencerKeypair.secretKey, { traderMldsaPubKey });

        expect(restored.trader.toLowerCase()).to.equal(randomOrder.trader.toLowerCase());
        expect(restored.baseToken).to.equal(randomOrder.baseToken);
        expect(restored.quoteToken).to.equal(randomOrder.quoteToken);
        expect(restored.side).to.equal(randomOrder.side);
        expect(restored.amount).to.equal(randomOrder.amount);
        expect(restored.limitPrice).to.equal(randomOrder.limitPrice);
        expect(restored.orderNonce).to.equal(randomOrder.orderNonce);
        expect(restored.expiryBlock).to.equal(randomOrder.expiryBlock);
        expect(restored.sigType).to.equal(signed.sigType);
      }
    });
  });

  // =========================================================================
  // Layer 10: Mempool Opacity & Protocol Message Registration
  // =========================================================================
  describe("Layer 10: Mempool Opacity & Protocol Message Registration", function () {
    const sensitiveOrder: OrderParams = {
      trader: "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561",
      baseToken: mockNativeQor,
      quoteToken: mockFusd,
      side: "BUY",
      amount: 999_888_777n,
      limitPrice: 1_234_567_890n,
      orderNonce: 777,
      expiryBlock: 10450000,
      epochId: 500
    };

    it("should guarantee complete mempool opacity (raw envelope contains zero trade substrings)", async function () {
      const signed = await signOrderEIP712(sensitiveOrder, traderWallet);
      const envelope = sealOrderWithValidKey(signed, 500);

      const rawSerializedEnvelope = JSON.stringify(envelope);
      expect(rawSerializedEnvelope).to.not.include("999888777");
      expect(rawSerializedEnvelope).to.not.include("1234567890");
      expect(rawSerializedEnvelope).to.not.include("7DE7d6CC73002f44A76334392555C9A4dDc0B561");
      expect(rawSerializedEnvelope).to.not.include("BUY");
    });

    it("should build valid /qorechain.pqc.v1.MsgRegisterKEMKey message via @qorechain/sdk", function () {
      const cosmosSender = "qor10hnadnrnqqh5ffmrxsuj24wf5nwupdtp0zw8kt";
      const kemMsg = msg.pqc.registerKemKey({
        sender: cosmosSender,
        publicKey: sequencerKeypair.publicKey,
        algorithmId: AlgorithmMLKEM1024
      });

      expect(kemMsg.typeUrl).to.equal("/qorechain.pqc.v1.MsgRegisterKEMKey");
      expect(kemMsg.value.sender).to.equal(cosmosSender);
      expect(kemMsg.value.algorithmId).to.equal(AlgorithmMLKEM1024);
      expect(kemMsg.value.publicKey.length).to.equal(ML_KEM_1024_PUBLIC_KEY_SIZE);
    });
  });

  // =========================================================================
  // Layer 11: Mandatory Fail-Closed KEM Verification & Key Rotation Intake Pause
  // =========================================================================
  describe("Layer 11: Mandatory Fail-Closed KEM Verification & Key Rotation Intake Pause", function () {
    let testOrder: AuthenticatedOrder;
    const sequencerAddress = "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561";

    beforeEach(async function () {
      const base: OrderParams = {
        trader: traderAddress,
        baseToken: mockNativeQor,
        quoteToken: mockFusd,
        side: "BUY",
        amount: 5_000_000_000n,
        limitPrice: 2_000_000_000_000_000_000n,
        orderNonce: 42,
        expiryBlock: 10450000,
        epochId: 200
      };
      testOrder = await signOrderEIP712(base, traderWallet);
    });

    // --- The 12 Targeted Verification, Freshness & Immutability Tests ---

    // Case 1: A valid fresh context
    it("Case 1: should successfully seal and unseal using an authentic fresh VerifiedKemContext", function () {
      const validResponse: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: sequencerAddress,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(sequencerKeypair.publicKey).toString("base64")
        }
      };

      const verifiedContext = createVerifiedKemContext({
        registryResponse: validResponse,
        expectedSequencerAddress: sequencerAddress,
        contractKemKeyHash: sequencerKemFingerprint
      });

      const envelope = sealOrder(testOrder, verifiedContext, 200);
      expect(envelope).to.not.be.undefined;
      expect(envelope.kemKeyFingerprint).to.equal(sequencerKemFingerprint);
      expect(envelope.epochId).to.equal(200);

      const unsealed = unsealOrder(envelope, sequencerKeypair.secretKey);
      expect(unsealed.trader.toLowerCase()).to.equal(traderAddress.toLowerCase());
      expect(unsealed.amount).to.equal(testOrder.amount);
    });

    // Case 2: A context whose KEM registry key changes
    it("Case 2: should reject sealing when KEM registry key changes after context verification", function () {
      const validResponse: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: sequencerAddress,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(sequencerKeypair.publicKey).toString("base64")
        }
      };
      const context = createVerifiedKemContext({
        registryResponse: validResponse,
        expectedSequencerAddress: sequencerAddress,
        contractKemKeyHash: sequencerKemFingerprint
      });

      // Registry key changes on QoreChain
      const rogueKey = generateKemKeypair();
      const updatedRegistryRecord: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: sequencerAddress,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(rogueKey.publicKey).toString("base64")
        }
      };

      // Assert freshness detection throws and marks context stale
      expect(() => {
        context.assertFreshness({ latestRegistryRecord: updatedRegistryRecord });
      }).to.throw("KEM_CONTEXT_STALE: QoreChain KEM registry key has changed since context verification");

      // Subsequent sealOrder must fail closed before encapsulation
      let envelope: any;
      expect(() => {
        envelope = sealOrder(testOrder, context, 200);
      }).to.throw("KEM_CONTEXT_STALE");
      expect(envelope).to.be.undefined;
    });

    // Case 3: A context whose contract commitment changes
    it("Case 3: should reject sealing when Settler contract commitment changes after verification", function () {
      const validResponse: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: sequencerAddress,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(sequencerKeypair.publicKey).toString("base64")
        }
      };
      const context = createVerifiedKemContext({
        registryResponse: validResponse,
        expectedSequencerAddress: sequencerAddress,
        contractKemKeyHash: sequencerKemFingerprint
      });

      const newCommitment = ethers.keccak256(crypto.randomBytes(32));
      expect(() => {
        context.assertFreshness({ latestContractKemKeyHash: newCommitment });
      }).to.throw("KEM_CONTEXT_STALE: OreVeilSettler KEM commitment has changed since context verification");

      let envelope: any;
      expect(() => {
        envelope = sealOrder(testOrder, context, 200);
      }).to.throw("KEM_CONTEXT_STALE");
      expect(envelope).to.be.undefined;
    });

    // Case 4: A pending key rotation
    it("Case 4: should reject context creation and sealing when key rotation is pending authoritatively", function () {
      const validResponse: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: sequencerAddress,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(sequencerKeypair.publicKey).toString("base64")
        }
      };

      // 4a: createVerifiedKemContext rejects when rotationPendingOnChain is true
      expect(() => {
        createVerifiedKemContext({
          registryResponse: validResponse,
          expectedSequencerAddress: sequencerAddress,
          contractKemKeyHash: sequencerKemFingerprint,
          rotationPendingOnChain: true
        });
      }).to.throw("KEM_ROTATION_PAUSE: On-chain key rotation is scheduled and pending on OreVeilSettler");

      // 4b: Existing context assertFreshness rejects when rotation is scheduled on-chain
      const context = createVerifiedKemContext({
        registryResponse: validResponse,
        expectedSequencerAddress: sequencerAddress,
        contractKemKeyHash: sequencerKemFingerprint
      });
      expect(() => {
        context.assertFreshness({ rotationPendingOnChain: true });
      }).to.throw("KEM_ROTATION_PAUSE");

      // sealOrder must immediately reject
      let envelope: any;
      expect(() => {
        envelope = sealOrder(testOrder, context, 200);
      }).to.throw("sealOrder: order intake is paused during active KEM key rotation");
      expect(envelope).to.be.undefined;
    });

    // Case 5: A removed registry key
    it("Case 5: should reject context creation and freshness assertion when registry key is removed", function () {
      const missingResponse: QoreChainKemKeyResponse = { found: false };

      // 5a: createVerifiedKemContext rejects
      expect(() => {
        createVerifiedKemContext({
          registryResponse: missingResponse,
          expectedSequencerAddress: sequencerAddress,
          contractKemKeyHash: sequencerKemFingerprint
        });
      }).to.throw(`KEM key not found for address ${sequencerAddress}`);

      // 5b: assertFreshness marks stale and throws when key is removed
      const validResponse: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: sequencerAddress,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(sequencerKeypair.publicKey).toString("base64")
        }
      };
      const context = createVerifiedKemContext({
        registryResponse: validResponse,
        expectedSequencerAddress: sequencerAddress,
        contractKemKeyHash: sequencerKemFingerprint
      });
      expect(() => {
        context.assertFreshness({ latestRegistryRecord: missingResponse });
      }).to.throw("KEM_CONTEXT_STALE: QoreChain KEM registry key was removed or not found");

      let envelope: any;
      expect(() => {
        envelope = sealOrder(testOrder, context, 200);
      }).to.throw("KEM_CONTEXT_STALE");
      expect(envelope).to.be.undefined;
    });

    // Case 6: An unavailable registry endpoint
    it("Case 6: should reject resolveVerifiedKemContext when QoreChain KEM registry endpoint is unavailable", async function () {
      const mockProvider: KemVerificationProvider = {
        fetchKemRecord: async () => {
          throw new Error("HTTP 503 Service Unavailable");
        },
        fetchContractKemKeyHash: async () => sequencerKemFingerprint,
        isRotationPending: async () => false
      };

      let context: any;
      try {
        context = await resolveVerifiedKemContext(mockProvider, sequencerAddress, DEFAULT_SETTLER_ADDRESS);
        expect.fail("Expected resolveVerifiedKemContext to reject");
      } catch (err: any) {
        expect(err.message).to.include("QoreChain KEM registry unavailable");
      }
      expect(context).to.be.undefined;
    });

    // Case 7: An unavailable contract provider
    it("Case 7: should reject resolveVerifiedKemContext when OreVeilSettler contract commitment cannot be retrieved", async function () {
      const validResponse: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: sequencerAddress,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(sequencerKeypair.publicKey).toString("base64")
        }
      };

      const mockProvider: KemVerificationProvider = {
        fetchKemRecord: async () => validResponse,
        fetchContractKemKeyHash: async () => {
          throw new Error("RPC network timeout");
        },
        isRotationPending: async () => false
      };

      let context: any;
      try {
        context = await resolveVerifiedKemContext(mockProvider, sequencerAddress, DEFAULT_SETTLER_ADDRESS);
        expect.fail("Expected resolveVerifiedKemContext to reject");
      } catch (err: any) {
        expect(err.message).to.include("OreVeilSettler KEM commitment cannot be retrieved");
      }
      expect(context).to.be.undefined;
    });

    // Case 8: Mutation of the public key after context creation
    it("Case 8: should protect KEM public key against runtime in-place byte mutation", function () {
      const validResponse: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: sequencerAddress,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(sequencerKeypair.publicKey).toString("base64")
        }
      };
      const context = createVerifiedKemContext({
        registryResponse: validResponse,
        expectedSequencerAddress: sequencerAddress,
        contractKemKeyHash: sequencerKemFingerprint
      });

      // Caller retrieves pubkey and attempts to mutate byte array in place
      const leakedKey = context.sequencerKemPubKey;
      leakedKey[0] = 0xff;
      leakedKey[1] = 0xee;

      // Internal key MUST remain unchanged due to defensive copy
      const freshKey = context.sequencerKemPubKey;
      expect(freshKey[0]).to.equal(sequencerKeypair.publicKey[0]);
      expect(freshKey[1]).to.equal(sequencerKeypair.publicKey[1]);

      // Sealing with context remains completely authentic and uncorrupted
      const env = sealOrder(testOrder, context, 200);
      const unsealed = unsealOrder(env, sequencerKeypair.secretKey);
      expect(unsealed.trader.toLowerCase()).to.equal(traderAddress.toLowerCase());
    });

    // Case 9: Mutation of the context's fingerprint
    it("Case 9: should enforce runtime immutability on contract fingerprint and sequencer address", function () {
      const validResponse: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: sequencerAddress,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(sequencerKeypair.publicKey).toString("base64")
        }
      };
      const context = createVerifiedKemContext({
        registryResponse: validResponse,
        expectedSequencerAddress: sequencerAddress,
        contractKemKeyHash: sequencerKemFingerprint
      });

      // Context is frozen: property assignment throws in strict mode or is ignored
      expect(() => {
        "use strict";
        (context as any).contractKemKeyHash = "0x" + "00".repeat(32);
      }).to.throw();

      expect(context.contractKemKeyHash).to.equal(sequencerKemFingerprint.toLowerCase());
    });

    // Case 10: Attempts to forge or reconstruct a context
    it("Case 10: should strictly reject manually forged or plain unbranded context objects", function () {
      // 10a: Manual direct instantiation throws
      expect(() => {
        new (VerifiedKemContext as any)(
          "FAKE_TOKEN",
          {
            sequencerAddress,
            sequencerKemPubKey: sequencerKeypair.publicKey,
            contractKemKeyHash: sequencerKemFingerprint,
            isRotationPaused: false
          }
        );
      }).to.throw("VerifiedKemContext: direct manual instantiation prohibited");

      // 10b: Plain object literal rejected in sealOrder
      const forgedObject = {
        sequencerAddress,
        sequencerKemPubKey: sequencerKeypair.publicKey,
        contractKemKeyHash: sequencerKemFingerprint,
        isRotationPaused: false,
        verifiedAtTimestamp: Date.now(),
        assertFresh: () => {}
      };

      let envelope: any;
      expect(() => {
        envelope = sealOrder(testOrder, forgedObject as any, 200);
      }).to.throw("sealOrder: invalid VerifiedKemContext");
      expect(envelope).to.be.undefined;
    });

    // Case 11: Attempts to use stale context data without a refresh
    it("Case 11: should reject sealing with expired context and allow recovery only after refresh", async function () {
      const validResponse: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: sequencerAddress,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(sequencerKeypair.publicKey).toString("base64")
        }
      };

      // Create a short-lived context with a 10ms validity window
      const shortLivedContext = createVerifiedKemContext({
        registryResponse: validResponse,
        expectedSequencerAddress: sequencerAddress,
        contractKemKeyHash: sequencerKemFingerprint,
        freshnessPolicy: {
          maxAgeMs: 10 // 10ms expiry
        }
      });

      // Wait 25ms to exceed freshness window
      await new Promise(resolve => setTimeout(resolve, 25));

      // Attempting to seal with stale context must fail closed before encapsulation
      let envelope: any;
      expect(() => {
        envelope = sealOrder(testOrder, shortLivedContext, 200);
      }).to.throw("KEM_CONTEXT_STALE: VerifiedKemContext has expired");
      expect(envelope).to.be.undefined;

      // Now refresh against authoritative provider
      const mockProvider: KemVerificationProvider = {
        fetchKemRecord: async () => validResponse,
        fetchContractKemKeyHash: async () => sequencerKemFingerprint,
        isRotationPending: async () => false
      };

      await shortLivedContext.refresh(mockProvider);

      // Now context is fresh and sealing succeeds cleanly!
      const freshEnv = sealOrder(testOrder, shortLivedContext, 200);
      expect(freshEnv).to.not.be.undefined;
      const unsealed = unsealOrder(freshEnv, sequencerKeypair.secretKey);
      expect(unsealed.trader.toLowerCase()).to.equal(traderAddress.toLowerCase());
    });

    // Case 12: Production application path isolation: raw encryption utility and test token are NOT exposed on client API
    it("Case 12: should verify raw encryption utility and authorization token are NOT exposed on client API", function () {
      // Production orderClient module MUST NOT export sealRawPayload or LOW_LEVEL_CRYPTO_TEST_TOKEN
      expect((orderClientModule as any).sealRawPayload).to.be.undefined;
      expect((orderClientModule as any).LOW_LEVEL_CRYPTO_TEST_TOKEN).to.be.undefined;

      // Low-level cryptographic testing is strictly isolated to test/helpers/testCryptoUtils.ts
      const rawPayload = Buffer.from("arbitrary benchmark payload for isolated test helper", "utf8");
      const envelope = sealRawPayloadForTesting(
        rawPayload,
        sequencerKeypair.publicKey,
        200,
        DEFAULT_CHAIN_ID,
        DEFAULT_SETTLER_ADDRESS
      );
      expect(envelope).to.not.be.undefined;
      expect(envelope.protocolVersion).to.equal(PROTOCOL_VERSION);
    });

    // Case 13: Single-use context consumption enforcement before encapsulation
    it("Case 13: should enforce single-use context consumption and reject reuse before encapsulation", function () {
      const validResponse: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: sequencerAddress,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(sequencerKeypair.publicKey).toString("base64")
        }
      };

      const singleUseContext = createVerifiedKemContext({
        registryResponse: validResponse,
        expectedSequencerAddress: sequencerAddress,
        contractKemKeyHash: sequencerKemFingerprint,
        freshnessPolicy: {
          singleUse: true
        }
      });

      expect(singleUseContext.isConsumed).to.be.false;

      // First sealing with single-use context succeeds
      const envelope1 = sealOrder(testOrder, singleUseContext, 200);
      expect(envelope1).to.not.be.undefined;
      expect(singleUseContext.isConsumed).to.be.true;

      // Second sealing attempt with the same single-use context MUST strictly fail closed before encapsulation
      expect(() => {
        sealOrder(testOrder, singleUseContext, 200);
      }).to.throw(
        "KEM_CONTEXT_STALE: VerifiedKemContext has already been consumed (single-use policy). Fresh verification required."
      );
    });

    // Case 14: Authoritative rotation state verification via mandatory isRotationPending()
    it("Case 14: should enforce mandatory isRotationPending() on provider and fail closed when pending or unavailable", async function () {
      const validResponse: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: sequencerAddress,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(sequencerKeypair.publicKey).toString("base64")
        }
      };

      // 14a: Provider without isRotationPending method is rejected
      const incompleteProvider = {
        fetchKemRecord: async () => validResponse,
        fetchContractKemKeyHash: async () => sequencerKemFingerprint
      } as any;

      let err14a: any;
      try {
        await resolveVerifiedKemContext(incompleteProvider, sequencerAddress, DEFAULT_SETTLER_ADDRESS);
        expect.fail("Expected resolveVerifiedKemContext to reject incomplete provider");
      } catch (err: any) {
        err14a = err;
        expect(err.message).to.include("provider must implement mandatory isRotationPending() method");
      }
      expect(err14a).to.not.be.undefined;

      // 14b: Provider where isRotationPending returns true fails closed immediately with KEM_ROTATION_PAUSE
      const pendingRotationProvider: KemVerificationProvider = {
        fetchKemRecord: async () => validResponse,
        fetchContractKemKeyHash: async () => sequencerKemFingerprint,
        isRotationPending: async () => true
      };

      let err14b: any;
      try {
        await resolveVerifiedKemContext(pendingRotationProvider, sequencerAddress, DEFAULT_SETTLER_ADDRESS);
        expect.fail("Expected resolveVerifiedKemContext to reject pending rotation");
      } catch (err: any) {
        err14b = err;
        expect(err.message).to.include("KEM_ROTATION_PAUSE");
      }
      expect(err14b).to.not.be.undefined;

      // 14c: Provider where isRotationPending throws fails closed with rotation status cannot be retrieved
      const failingRotationProvider: KemVerificationProvider = {
        fetchKemRecord: async () => validResponse,
        fetchContractKemKeyHash: async () => sequencerKemFingerprint,
        isRotationPending: async () => {
          throw new Error("RPC node timeout querying rotationPending()");
        }
      };

      let err14c: any;
      try {
        await resolveVerifiedKemContext(failingRotationProvider, sequencerAddress, DEFAULT_SETTLER_ADDRESS);
        expect.fail("Expected resolveVerifiedKemContext to reject failing rotation query");
      } catch (err: any) {
        err14c = err;
        expect(err.message).to.include("rotation status cannot be retrieved");
        expect(err.message).to.include("RPC node timeout querying rotationPending()");
      }
      expect(err14c).to.not.be.undefined;

      // 14d: Provider where isRotationPending returns non-boolean fails closed
      const nonBooleanRotationProvider: KemVerificationProvider = {
        fetchKemRecord: async () => validResponse,
        fetchContractKemKeyHash: async () => sequencerKemFingerprint,
        isRotationPending: (async () => "pending" as any)
      };

      let err14d: any;
      try {
        await resolveVerifiedKemContext(nonBooleanRotationProvider, sequencerAddress, DEFAULT_SETTLER_ADDRESS);
        expect.fail("Expected resolveVerifiedKemContext to reject non-boolean rotation query");
      } catch (err: any) {
        err14d = err;
        expect(err.message).to.include("rotation status cannot be retrieved");
        expect(err.message).to.include("non-boolean value");
      }
      expect(err14d).to.not.be.undefined;
    });

    // --- Supplementary Factory & Registry Security Checks ---

    it("should reject createVerifiedKemContext if QoreChain KEM registry record is missing or not found", function () {
      const missingResponse: QoreChainKemKeyResponse = { found: false };

      expect(() =>
        createVerifiedKemContext({
          registryResponse: missingResponse,
          expectedSequencerAddress: sequencerAddress,
          contractKemKeyHash: sequencerKemFingerprint
        })
      ).to.throw(`KEM key not found for address ${sequencerAddress}`);
    });

    it("should reject createVerifiedKemContext if contractKemKeyHash is empty or invalid format", function () {
      const validResponse: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: sequencerAddress,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(sequencerKeypair.publicKey).toString("base64")
        }
      };

      expect(() =>
        createVerifiedKemContext({
          registryResponse: validResponse,
          expectedSequencerAddress: sequencerAddress,
          contractKemKeyHash: ""
        })
      ).to.throw("contractKemKeyHash is required");

      expect(() =>
        createVerifiedKemContext({
          registryResponse: validResponse,
          expectedSequencerAddress: sequencerAddress,
          contractKemKeyHash: "0x1234"
        })
      ).to.throw("contractKemKeyHash must be a valid 32-byte hex string");

      expect(() =>
        createVerifiedKemContext({
          registryResponse: validResponse,
          expectedSequencerAddress: sequencerAddress,
          contractKemKeyHash: ethers.ZeroHash
        })
      ).to.throw("contractKemKeyHash cannot be ZeroHash");
    });

    it("should reject createVerifiedKemContext if registry public key does not match contract commitment", function () {
      const rogueKey = generateKemKeypair();
      const mismatchedResponse: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: sequencerAddress,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(rogueKey.publicKey).toString("base64")
        }
      };

      expect(() =>
        createVerifiedKemContext({
          registryResponse: mismatchedResponse,
          expectedSequencerAddress: sequencerAddress,
          contractKemKeyHash: sequencerKemFingerprint
        })
      ).to.throw("KEM_ROTATION_PAUSE: KEM registry key");
    });

    it("should enforce KEM rotation intake pause when registry is updated ahead of L1 activation", function () {
      const newKeypair = generateKemKeypair();
      const newFingerprint = ethers.keccak256(newKeypair.publicKey);

      // Scenario: Registry has updated to newKeypair, but L1 still has old commitment (sequencerKemFingerprint)
      const transitionState = checkKemRotationTransition({
        registryKey: newKeypair.publicKey,
        onChainContractHash: sequencerKemFingerprint,
        pendingRotationHash: newFingerprint,
        timelockPassed: false
      });

      expect(transitionState.status).to.equal("ROTATION_PAUSED");
      expect(transitionState.canSealOrders).to.be.false;
      expect(transitionState.reason).to.include("Order intake paused");

      // Verify createVerifiedKemContext rejects with KEM_ROTATION_PAUSE
      const newResponse: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: sequencerAddress,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(newKeypair.publicKey).toString("base64")
        }
      };

      expect(() =>
        createVerifiedKemContext({
          registryResponse: newResponse,
          expectedSequencerAddress: sequencerAddress,
          contractKemKeyHash: sequencerKemFingerprint
        })
      ).to.throw("KEM_ROTATION_PAUSE");
    });

    it("should allow sequencer to retain historical key and drain pending batches via SequencerKemKeyRing", async function () {
      // 1. Initial key ring with key #1
      const keyRing = new SequencerKemKeyRing(sequencerKeypair);

      // 2. Order sealed under key #1 before rotation
      const envBeforeRotation = sealOrderWithValidKey(testOrder, 200);

      // 3. Key rotation occurs: new key #2 is registered on the ring
      const newKeypair = generateKemKeypair();
      const newFingerprint = ethers.keccak256(newKeypair.publicKey);
      keyRing.registerRotatedKey(newKeypair);

      expect(keyRing.getActiveFingerprint()).to.equal(newFingerprint.toLowerCase());

      // 4. Sequencer can STILL unseal the historical order using the key ring!
      const unsealedOld = unsealOrder(envBeforeRotation, keyRing);
      expect(unsealedOld.trader.toLowerCase()).to.equal(traderAddress.toLowerCase());

      // 5. Order sealed under new key #2 can also be unsealed by the key ring
      const order201 = await signOrderEIP712({ ...testOrder, epochId: 201 }, traderWallet);
      const newResponse: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: sequencerAddress,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(newKeypair.publicKey).toString("base64")
        }
      };
      const newContext = createVerifiedKemContext({
        registryResponse: newResponse,
        expectedSequencerAddress: sequencerAddress,
        contractKemKeyHash: newFingerprint
      });
      const envAfterRotation = sealOrder(
        order201,
        newContext,
        201,
        DEFAULT_CHAIN_ID,
        DEFAULT_SETTLER_ADDRESS
      );
      const unsealedNew = unsealOrder(envAfterRotation, keyRing);
      expect(unsealedNew.trader.toLowerCase()).to.equal(traderAddress.toLowerCase());

      // 6. Purging historical key works safely
      const purged = keyRing.purgeHistoricalKey(sequencerKemFingerprint);
      expect(purged).to.be.true;

      // Unsealing with purged historical key now fails
      expect(() => unsealOrder(envBeforeRotation, keyRing)).to.throw("no secret key found for KEM fingerprint");
    });

    it("should resume order sealing and transition to SYNCHRONIZED once L1 activates the new KEM fingerprint", async function () {
      const newKeypair = generateKemKeypair();
      const newFingerprint = ethers.keccak256(newKeypair.publicKey);

      // 1. Check transition state after L1 activateKeyRotation() updates on-chain commitment
      const transitionState = checkKemRotationTransition({
        registryKey: newKeypair.publicKey,
        onChainContractHash: newFingerprint
      });

      expect(transitionState.status).to.equal("SYNCHRONIZED");
      expect(transitionState.canSealOrders).to.be.true;
      expect(transitionState.activeFingerprint).to.equal(newFingerprint.toLowerCase());

      // 2. Verify new orders can now be verified and sealed cleanly
      const newResponse: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: sequencerAddress,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(newKeypair.publicKey).toString("base64")
        }
      };

      const newVerifiedContext = createVerifiedKemContext({
        registryResponse: newResponse,
        expectedSequencerAddress: sequencerAddress,
        contractKemKeyHash: newFingerprint
      });

      const order202 = await signOrderEIP712({ ...testOrder, epochId: 202 }, traderWallet);
      const env = sealOrder(order202, newVerifiedContext, 202);
      const unsealed = unsealOrder(env, newKeypair.secretKey, {
        expectedChainId: DEFAULT_CHAIN_ID,
        expectedSettlerAddress: DEFAULT_SETTLER_ADDRESS,
        expectedEpochId: 202
      });
      expect(unsealed.trader.toLowerCase()).to.equal(traderAddress.toLowerCase());
    });

    it("should reject cross-epoch replay and protocolVersion mismatch in unsealOrder", async function () {
      const kp = generateKemKeypair();
      const fp = ethers.keccak256(kp.publicKey);
      const ctx = createVerifiedKemContext({
        registryResponse: {
          found: true,
          key: {
            address: sequencerAddress,
            algorithm_id: 2,
            algorithm_name: "ML-KEM-1024",
            public_key: Buffer.from(kp.publicKey).toString("base64")
          }
        },
        expectedSequencerAddress: sequencerAddress,
        contractKemKeyHash: fp
      });
      const order203 = await signOrderEIP712({ ...testOrder, epochId: 203 }, traderWallet);
      const env203 = sealOrder(order203, ctx, 203, DEFAULT_CHAIN_ID, DEFAULT_SETTLER_ADDRESS);

      // 1. Cross-epoch replay rejected when caller specifies expectedEpochId=204
      expect(() =>
        unsealOrder(env203, kp.secretKey, {
          expectedChainId: DEFAULT_CHAIN_ID,
          expectedSettlerAddress: DEFAULT_SETTLER_ADDRESS,
          expectedEpochId: 204
        })
      ).to.throw("epochId mismatch (expected 204, got 203)");

      // 2. Matching expectedEpochId succeeds
      const ok = unsealOrder(env203, kp.secretKey, {
        expectedChainId: DEFAULT_CHAIN_ID,
        expectedSettlerAddress: DEFAULT_SETTLER_ADDRESS,
        expectedEpochId: 203
      });
      expect(ok.epochId).to.equal(203);

      // 3. Forged or missing protocolVersion strictly rejected before decryption
      const forgedProto = { ...env203, protocolVersion: "OREVEIL_FBA_V99" as any };
      expect(() =>
        unsealOrder(forgedProto, kp.secretKey, {
          expectedChainId: DEFAULT_CHAIN_ID,
          expectedSettlerAddress: DEFAULT_SETTLER_ADDRESS,
          expectedEpochId: 203
        })
      ).to.throw("protocolVersion mismatch");

      const missingProto = { ...env203, protocolVersion: undefined as any };
      expect(() =>
        unsealOrder(missingProto, kp.secretKey, {
          expectedChainId: DEFAULT_CHAIN_ID,
          expectedSettlerAddress: DEFAULT_SETTLER_ADDRESS,
          expectedEpochId: 203
        })
      ).to.throw("protocolVersion mismatch");
    });
  });
});
