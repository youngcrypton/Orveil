// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/**
 * @title IPQCStatus
 * @notice Native EVM Post-Quantum Key Status Precompile Interface on QoreChain.
 * Target Precompile Address: 0x0000000000000000000000000000000000000a02
 * Queries whether an on-chain address has registered a valid post-quantum public key.
 */
interface IPQCStatus {
    /**
     * @notice Inspects the post-quantum key registration status of an address.
     * @param target Address to query on QoreChain.
     * @return registered True if the address has registered a valid post-quantum public key.
     * @return algorithmId Numeric identifier of the registered PQC algorithm (1 = ML-DSA-87).
     * @return pubkey The full post-quantum public key (2,592 bytes for ML-DSA-87).
     * @return possessionProven True if cryptographic proof-of-possession was verified by consensus.
     */
    function pqcKeyStatus(
        address target
    )
        external
        view
        returns (
            bool registered,
            uint8 algorithmId,
            bytes memory pubkey,
            bool possessionProven
        );
}
