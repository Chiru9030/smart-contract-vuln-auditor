pragma solidity ^0.8.0;

contract MockVulnerable {
    mapping(address => uint) balances;

    // Vulnerable to Reentrancy
    function withdraw() public {
        uint bal = balances[msg.sender];
        require(bal > 0);

        // State is NOT updated before the call
        (bool sent, ) = msg.sender.call{value: bal}("");
        require(sent, "Failed to send Ether");

        balances[msg.sender] = 0;
    }

    // Vulnerable Auth
    function changeOwner(address newOwner) public {
        require(tx.origin == owner, "Not authorized");
        owner = newOwner;
    }
}
