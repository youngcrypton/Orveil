// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IPQCVerifier} from "../interfaces/IPQCVerifier.sol";

contract MockPQCVerifier is IPQCVerifier {
    bool public isValid = true;
    bool public shouldRevert = false;

    function configure(bool _valid, bool _revert) external {
        isValid = _valid;
        shouldRevert = _revert;
    }

    function pqcVerify(
        bytes calldata,
        bytes calldata,
        bytes calldata
    ) external view override returns (bool valid) {
        if (shouldRevert) {
            revert("MockVerifierReverted");
        }
        return isValid;
    }
}

contract MockPQCVerifierRelay is IPQCVerifier {
    address public immutable controller;

    constructor(address _controller) {
        controller = _controller;
    }

    function pqcVerify(
        bytes calldata pubkey,
        bytes calldata signature,
        bytes calldata message
    ) external view override returns (bool valid) {
        return IPQCVerifier(controller).pqcVerify(pubkey, signature, message);
    }
}
