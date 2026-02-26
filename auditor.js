const fs = require('fs');

const VULNERABILITY_PATTERNS = [
    {
        id: "REENTRANCY",
        regex: /\.call\{value:/,
        description: "Usage of .call{value: ...} found. Ensure state variables are updated BEFORE the external call to prevent Reentrancy attacks."
    },
    {
        id: "TX_ORIGIN_AUTH",
        regex: /tx\.origin\s*==/,
        description: "tx.origin is used for authorization. This is vulnerable to phishing attacks. Use msg.sender instead."
    },
    {
        id: "UNCHECKED_MATH",
        regex: /block\.timestamp/,
        description: "block.timestamp is used. Be aware that miners can manipulate this slightly."
    }
];

function analyzeContract(filePath) {
    console.log(`[*] Auditing Smart Contract: ${filePath}`);

    if (!fs.existsSync(filePath)) {
        console.error("[-] File not found.");
        return;
    }

    const code = fs.readFileSync(filePath, 'utf-8');
    const lines = code.split('\n');
    let vulnerabilitiesFound = 0;

    lines.forEach((line, index) => {
        VULNERABILITY_PATTERNS.forEach(rule => {
            if (rule.regex.test(line)) {
                console.log(`\n[CRITICAL] Vuln ID: ${rule.id}`);
                console.log(`  -> Line ${index + 1}: ${line.trim()}`);
                console.log(`  -> Advice: ${rule.description}`);
                vulnerabilitiesFound++;
            }
        });
    });

    console.log(`\n[*] Audit Complete. Total Vulnerabilities Found: ${vulnerabilitiesFound}`);
}

// Check if file is passed as arg, else analyze the mock
const targetFile = process.argv[2] || 'MockVulnerable.sol';
analyzeContract(targetFile);
