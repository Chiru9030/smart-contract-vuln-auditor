# Smart Contract Vulnerability Auditor

A lightweight Static Analysis tool crafted in Node.js to scan Ethereum Solidity smart contracts (`.sol` files) for devastating, million-dollar vulnerabilities.

## Features
- **Reentrancy Detection**: Highlights external `.call` functions that occur before state changes (the exact vulnerability responsible for the infamous DAO hack).
- **tx.origin Phishing**: Flags insecure authorization patterns.

## Usage
```bash
# Run against the included mock vulnerable contract
node auditor.js MockVulnerable.sol
```
