import * as fs from "fs";
import * as path from "path";
import * as crypto from "crypto";

export interface CryptoAsset {
  type: string;
  name: string;
  version?: string;
  description: string;
  cryptoProperties: {
    assetType: "algorithm" | "certificate" | "protocol";
    algorithmProperties: {
      primitive?: string;
      parameterSetIdentifier?: string;
      curve?: string;
      securityLevel?: number;
      quantumSafe: boolean;
      standards: string[];
      keyLength?: number;
      signatureLength?: number;
      cipherTextLength?: number;
      sharedSecretLength?: number;
      ivLength?: number;
      tagLength?: number;
      digestLength?: number;
      domain?: string;
      precompileAddress?: string;
    };
  };
}

export interface CycloneDxCbom {
  bomFormat: "CycloneDX";
  specVersion: "1.6";
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: {
      components: Array<{
        type: string;
        name: string;
        version: string;
        author?: string;
      }>;
    };
    component: {
      type: string;
      name: string;
      version: string;
      description: string;
      licenses?: Array<{ license: { id: string } }>;
    };
  };
  components: CryptoAsset[];
  dependencies: Array<{ ref: string; dependsOn: string[] }>;
  properties?: Array<{ name: string; value: string }>;
}

/**
 * Generates the official CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) for OreVeil.
 */
export function generateCbom(): CycloneDxCbom {
  const timestamp = new Date().toISOString();
  const uuid = crypto.randomUUID();

  const components: CryptoAsset[] = [
    {
      type: "cryptographic-asset",
      name: "ML-DSA-87",
      version: "FIPS-204",
      description:
        "NIST FIPS 204 Module-Lattice-Based Digital Signature Algorithm (Dilithium-5) used for sequencer batch anchoring and on-chain verification via QoreChain precompile 0x...0a01.",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "signature",
          parameterSetIdentifier: "ML-DSA-87",
          securityLevel: 5,
          quantumSafe: true,
          standards: ["NIST FIPS 204"],
          keyLength: 2592, // bytes
          signatureLength: 4627, // bytes
          precompileAddress: "0x0000000000000000000000000000000000000a01"
        }
      }
    },
    {
      type: "cryptographic-asset",
      name: "ML-DSA-44",
      version: "FIPS-204",
      description:
        "NIST FIPS 204 Module-Lattice-Based Digital Signature Algorithm (Dilithium-2, domain qledger-v1) used for opt-in client-side post-quantum trader order authentication.",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "signature",
          parameterSetIdentifier: "ML-DSA-44",
          securityLevel: 2,
          quantumSafe: true,
          standards: ["NIST FIPS 204"],
          keyLength: 1312, // bytes
          signatureLength: 2420, // bytes
          domain: "qledger-v1"
        }
      }
    },
    {
      type: "cryptographic-asset",
      name: "ML-KEM-1024",
      version: "FIPS-203",
      description:
        "NIST FIPS 203 Module-Lattice-Based Key-Encapsulation Mechanism (Kyber-1024) used for client-side confidential order sealing, preventing mempool front-running and MEV exploitation.",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "kem",
          parameterSetIdentifier: "ML-KEM-1024",
          securityLevel: 5,
          quantumSafe: true,
          standards: ["NIST FIPS 203"],
          keyLength: 1568, // bytes
          cipherTextLength: 1568, // bytes
          sharedSecretLength: 32 // bytes
        }
      }
    },
    {
      type: "cryptographic-asset",
      name: "SHAKE-256",
      version: "FIPS-202",
      description:
        "NIST FIPS 202 Extendable Output Function (XOF) used for hybrid sign-bytes domain separation (qorechain-pqc-hybrid-v2) and commitment digest construction.",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "xof",
          quantumSafe: true,
          standards: ["NIST FIPS 202"],
          domain: "qorechain-pqc-hybrid-v2"
        }
      }
    },
    {
      type: "cryptographic-asset",
      name: "AES-256-GCM",
      version: "NIST-SP-800-38D",
      description:
        "Galois/Counter Mode authenticated symmetric cipher used for confidential order envelope payloads, ensuring authenticated ciphertext confidentiality.",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "authenticated-symmetric",
          keyLength: 256, // bits
          ivLength: 96, // bits
          tagLength: 128, // bits
          quantumSafe: true, // 128-bit quantum security against Grover search
          standards: ["NIST SP 800-38D"]
        }
      }
    },
    {
      type: "cryptographic-asset",
      name: "Keccak-256",
      version: "Ethereum-SHA3",
      description:
        "Cryptographic hash function for EVM batch state root hashing, domain-separated Merkle withdrawal leaves, and Checks-Effects-Interactions double-spend replay defense.",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "hash",
          digestLength: 256, // bits
          quantumSafe: true, // >=128-bit collision resistance
          standards: ["FIPS 202 (pre-standard)", "Ethereum Yellow Paper"]
        }
      }
    },
    {
      type: "cryptographic-asset",
      name: "ECDSA-secp256k1",
      version: "SEC2-EIP712",
      description:
        "Classical elliptic-curve signature scheme used for L1 EVM transaction envelope signing (gated by QoreChain ML-DSA-87 EVM windows) and backward-compatible EIP-712 trader order authentication when requirePqOrderAuth=false. Explicitly excluded from L1 batch commitment anchoring.",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "signature",
          parameterSetIdentifier: "secp256k1",
          curve: "secp256k1",
          quantumSafe: false, // Classical ECDLP (vulnerable to Shor's algorithm)
          standards: ["SEC 2", "EIP-712", "Ethereum Yellow Paper"],
          keyLength: 256, // bits
          signatureLength: 65 // bytes (r, s, v)
        }
      }
    }
  ];

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${uuid}`,
    version: 1,
    metadata: {
      timestamp,
      tools: {
        components: [
          {
            type: "application",
            name: "@qorechain/qorescan",
            version: "0.1.0",
            author: "QoreChain Association"
          }
        ]
      },
      component: {
        type: "application",
        name: "oreveil",
        version: "0.1.0",
        description: "Post-Quantum Frequent Batch Auction (FBA) Rollup on QoreChain Diana Testnet",
        licenses: [{ license: { id: "MIT" } }]
      }
    },
    components,
    dependencies: [
      {
        ref: "oreveil",
        dependsOn: [
          "ML-DSA-87",
          "ML-DSA-44",
          "ML-KEM-1024",
          "SHAKE-256",
          "AES-256-GCM",
          "Keccak-256",
          "ECDSA-secp256k1"
        ]
      }
    ],
    properties: [
      { name: "oreveil:security-tier", value: "Hybrid Post-Quantum (NIST Level 5 Settlement & Confidentiality; Classical ECDSA Scoped to EVM Tx Envelopes & Opt-Out EIP-712 Orders)" },
      { name: "oreveil:batch-settlement-auth", value: "ML-DSA-87 (NIST FIPS 204 via 0x...0a01; zero classical batch anchoring)" },
      { name: "oreveil:order-confidentiality", value: "ML-KEM-1024 (NIST FIPS 203) + AES-256-GCM (256-bit key, 96-bit IV, 128-bit tag)" },
      { name: "oreveil:trader-order-auth", value: "ML-DSA-44 (NIST FIPS 204, qledger-v1, 1312B pk / 2420B sig) & ML-DSA-87 supported; classical ECDSA-secp256k1 (EIP-712) backward-compatible default (blockable via requirePqOrderAuth=true)" },
      { name: "oreveil:settler-precompile", value: "0x0000000000000000000000000000000000000a01" },
      { name: "oreveil:pqc-status-precompile", value: "0x0000000000000000000000000000000000000a02" }
    ]
  };
}

/**
 * Persists the CBOM inventory to cbom.json in the repository root.
 */
export function saveCbom(outputPath: string = path.join(__dirname, "..", "cbom.json")): string {
  const cbom = generateCbom();
  const jsonContent = JSON.stringify(cbom, null, 2);
  fs.writeFileSync(outputPath, jsonContent, "utf8");
  return outputPath;
}

export function main() {
  console.log("================================================================================");
  console.log("      OreVeil Protocol: Cryptographic Bill of Materials (CBOM) Audit            ");
  console.log("================================================================================");

  const outputPath = saveCbom();
  const cbom = JSON.parse(fs.readFileSync(outputPath, "utf8")) as CycloneDxCbom;

  console.log(`\n[SUCCESS] Generated CycloneDX 1.6 CBOM: ${outputPath}`);
  console.log(`Format:        ${cbom.bomFormat} ${cbom.specVersion}`);
  console.log(`Serial Number: ${cbom.serialNumber}`);
  console.log(`Timestamp:     ${cbom.metadata.timestamp}`);
  console.log(`Component:     ${cbom.metadata.component.name} (v${cbom.metadata.component.version})\n`);

  console.log("--------------------------------------------------------------------------------");
  console.log("                         CRYPTOGRAPHIC ASSET INVENTORY                          ");
  console.log("--------------------------------------------------------------------------------");
  console.log(
    "Asset Name".padEnd(16) +
    "Standard".padEnd(20) +
    "Security Level".padEnd(18) +
    "Quantum Safe".padEnd(15) +
    "Key/Sig Dimensions"
  );
  console.log("--------------------------------------------------------------------------------");

  for (const comp of cbom.components) {
    const props = comp.cryptoProperties.algorithmProperties;
    const standard = (props.standards || []).join(", ") || "-";
    const secLevel =
      props.securityLevel === 5
        ? "Level 5 (256-bit)"
        : props.securityLevel === 2
          ? "Level 2 (FIPS-204)"
          : props.securityLevel
            ? `Level ${props.securityLevel}`
            : "Standard";
    const qs = props.quantumSafe ? "[YES] Safe" : "[NO] Classical";
    const dims =
      props.primitive === "authenticated-symmetric"
        ? `${props.keyLength}-bit key / ${props.ivLength}-bit IV / ${props.tagLength}-bit tag`
        : props.primitive === "xof"
          ? "256-bit XOF (variable output)"
          : props.curve === "secp256k1"
            ? `${props.keyLength}-bit key / ${props.signatureLength || 65}B sig`
            : props.keyLength
              ? `${props.keyLength}B pk / ${props.signatureLength || props.cipherTextLength || 0}B payload`
              : `${props.digestLength || 0} bits`;

    console.log(
      comp.name.padEnd(18) +
      standard.padEnd(20) +
      secLevel.padEnd(18) +
      qs.padEnd(15) +
      dims
    );
  }

  console.log("--------------------------------------------------------------------------------");
  console.log("\n[VERDICT]: Hybrid PQC profile — L1 batch settlement commitments (ML-DSA-87) and confidential order envelopes (ML-KEM-1024 + AES-256-GCM) use NIST post-quantum algorithms.");
  console.log("Classical ECDSA-secp256k1 remains present for L1 EVM tx envelopes (gated by QoreChain ML-DSA-87 EVM windows) and optional backward-compatible EIP-712 trader orders (blockable via requirePqOrderAuth=true).");
  console.log("================================================================================\n");
}

if (require.main === module) {
  main();
}
