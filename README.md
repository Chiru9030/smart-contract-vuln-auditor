# Smart Contract Vulnerability Auditor

A Node.js security tool that statically analyzes Solidity smart contracts (`.sol`) for common developer pitfalls and known security vulnerabilities.

## 📖 Complete Brief
Smart contract vulnerabilities can lead to millions of dollars in stolen funds because the code is immutable once deployed to the blockchain. This project is a static analysis tool (linter) designed to scan Solidity source code before deployment. It utilizes pattern-matching heuristics (Regular Expressions) to detect some of the most infamous smart contract flaws, including:
- **Reentrancy Attacks:** Where an external contract is allowed to recursively call back into the original function before state changes are resolved.
- **Tx.Origin Phishing:** Where the deprecated `tx.origin` variable is used for authorization instead of `msg.sender`.
- **Timestamp Dependence:** Where miners could potentially manipulate block timestamps.

## ✨ Features
- **Static Code Analysis:** Scans `.sol` fles without needing to compile them or deploy them to a testnet.
- **Actionable Remediation Advice:** Not only flags the exact line of the vulnerability but also provides developer advice on how to fix it.
- **Mock Contract Included:** Comes bundled with `MockVulnerable.sol`, a heavily flawed dummy contract to demonstrate the tool's effectiveness immediately.

## 🛠 Prerequisites
- Node.js

## 🚀 How to Run

1. **Navigate to the auditor directory:**
   ```bash
   cd ./smart-contract-vuln-auditor/
   ```

2. **Run the auditor against the mock contract:**
   ```bash
   node auditor.js
   ```
   *By default, the script scans the bundled `MockVulnerable.sol` file.*

3. **Run the auditor against your own contract:**
   You can pass the path to any Solidity file as an argument:
   ```bash
   node auditor.js path/to/MyContract.sol
   ```

4. **Expected Output:**
   The CLI will output the discovered vulnerabilities, their severity, line numbers, and remediation advice:
   ```text
   [*] Auditing Smart Contract: MockVulnerable.sol

   [CRITICAL] Vuln ID: REENTRANCY
     -> Line 6: msg.sender.call{value: bal}("");
     -> Advice: Usage of .call{value: ...} found. Ensure state variables are updated BEFORE the external call to prevent Reentrancy attacks.
   ...
   [*] Audit Complete. Total Vulnerabilities Found: 3
   ```
