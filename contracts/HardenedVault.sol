// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract HardenedVault {
    mapping(address => uint256) public balances;
    address public owner;
    uint256 private locked;

    modifier nonReentrant() {
        require(locked == 0, "ReentrancyGuard: reentrant call");
        locked = 1;
        _;
        locked = 0;
    }

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external nonReentrant {
        uint256 bal = balances[msg.sender];
        require(bal > 0, "Zero balance");
        balances[msg.sender] = 0;
        (bool sent, ) = payable(msg.sender).call{value: bal}("");
        require(sent, "Transfer failed");
    }

    function transferOwnership(address newOwner) external {
        require(msg.sender == owner, "Unauthorized");
        require(newOwner != address(0), "Zero address disallowed");
        owner = newOwner;
    }
}
