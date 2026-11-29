// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

contract MockERC20 is ERC20 {
    uint256 public transferFeeBps = 0; // Basis points fee for testing fee-on-transfer protection

    constructor(string memory name, string memory symbol) ERC20(name, symbol) {
        _mint(msg.sender, 1000000 * 10 ** decimals());
    }

    function setFeeBps(uint256 bps) external {
        transferFeeBps = bps;
    }

    function transferFrom(
        address from,
        address to,
        uint256 amount
    ) public override returns (bool) {
        if (transferFeeBps > 0) {
            uint256 fee = (amount * transferFeeBps) / 10000;
            uint256 netAmount = amount - fee;
            _spendAllowance(from, _msgSender(), amount);
            _burn(from, fee);
            _transfer(from, to, netAmount);
            return true;
        }
        return super.transferFrom(from, to, amount);
    }
}
