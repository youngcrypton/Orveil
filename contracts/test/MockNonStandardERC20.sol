// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/**
 * @title MockNoReturnERC20
 * @notice Simulates non-standard ERC-20 tokens like USDT that do NOT return a boolean on transfer/transferFrom.
 * SafeERC20 should successfully decode this without reverting.
 */
contract MockNoReturnERC20 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor() {
        balanceOf[msg.sender] = 1000000 ether;
    }

    function transfer(address to, uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "insufficient balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }

    function transferFrom(address from, address to, uint256 amount) external {
        require(balanceOf[from] >= amount, "insufficient balance");
        require(allowance[from][msg.sender] >= amount, "insufficient allowance");
        balanceOf[from] -= amount;
        allowance[from][msg.sender] -= amount;
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external {
        allowance[msg.sender][spender] = amount;
    }
}

/**
 * @title MockFalseReturnERC20
 * @notice Simulates non-compliant ERC-20 tokens that return `false` on transfer/transferFrom instead of reverting.
 * SafeERC20 should revert with SafeERC20FailedOperation when false is returned.
 */
contract MockFalseReturnERC20 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    bool public shouldFail = false;

    constructor() {
        balanceOf[msg.sender] = 1000000 ether;
    }

    function setShouldFail(bool _fail) external {
        shouldFail = _fail;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        if (shouldFail) return false;
        require(balanceOf[msg.sender] >= amount, "insufficient balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        if (shouldFail) return false;
        require(balanceOf[from] >= amount, "insufficient balance");
        require(allowance[from][msg.sender] >= amount, "insufficient allowance");
        balanceOf[from] -= amount;
        allowance[from][msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }
}

/**
 * @title MockRevertingERC20
 * @notice Simulates an ERC-20 token whose outgoing transfer reverts.
 */
contract MockRevertingERC20 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    bool public shouldRevert = false;

    constructor() {
        balanceOf[msg.sender] = 1000000 ether;
    }

    function setShouldRevert(bool _revert) external {
        shouldRevert = _revert;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        if (shouldRevert) revert("MockRevertingERC20: forced transfer revert");
        require(balanceOf[msg.sender] >= amount, "insufficient balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "insufficient balance");
        require(allowance[from][msg.sender] >= amount, "insufficient allowance");
        balanceOf[from] -= amount;
        allowance[from][msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }
}
