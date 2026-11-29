// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IPQCStatus} from "../interfaces/IPQCStatus.sol";

contract MockPQCStatus is IPQCStatus {
    bool public isRegistered = true;
    uint8 public algoId = 1;
    bytes public storedPubKey;
    bool public isPossessionProven = true;
    bool public shouldRevert = false;

    function configure(
        bool _registered,
        uint8 _algoId,
        bytes memory _pubKey,
        bool _possessionProven,
        bool _revert
    ) external {
        isRegistered = _registered;
        algoId = _algoId;
        storedPubKey = _pubKey;
        isPossessionProven = _possessionProven;
        shouldRevert = _revert;
    }

    function pqcKeyStatus(
        address
    )
        external
        view
        override
        returns (
            bool registered,
            uint8 algorithmId,
            bytes memory pubkey,
            bool possessionProven
        )
    {
        if (shouldRevert) {
            revert("MockPrecompileReverted");
        }
        return (isRegistered, algoId, storedPubKey, isPossessionProven);
    }
}

contract MockPQCStatusRelay is IPQCStatus {
    address public immutable controller;

    constructor(address _controller) {
        controller = _controller;
    }

    function pqcKeyStatus(
        address target
    )
        external
        view
        override
        returns (
            bool registered,
            uint8 algorithmId,
            bytes memory pubkey,
            bool possessionProven
        )
    {
        return IPQCStatus(controller).pqcKeyStatus(target);
    }
}
