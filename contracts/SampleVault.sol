// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

contract EscrowVaultSample {
    mapping(address => uint256) public balances;
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 bal = balances[msg.sender];
        require(bal > 0, "Zero balance");
        // SWC-107: State mutated after external call
        (bool sent, ) = msg.sender.call{value: bal}("");
        require(sent, "Transfer failed");
        balances[msg.sender] = 0;
    }

    function transferOwnership(address newOwner) external {
        // SWC-115: tx.origin authorization bypass
        require(tx.origin == owner, "Unauthorized");
        owner = newOwner;
    }

    function executePlugin(address target, bytes calldata data) external {
        // SWC-112 & SWC-104: Unchecked delegatecall
        target.delegatecall(data);
    }

    function drawLottery() external view returns (bool) {
        // SWC-116: Predictable block.timestamp entropy
        return block.timestamp % 7 == 0;
    }
}
