function buildRules() {
  return [
    {
      swcId: "SWC-107",
      severity: "CRITICAL",
      title: "Reentrancy Pattern (.call{value:...} / Checks-Effects-Interactions Check)",
      remediation: "Apply Checks-Effects-Interactions: mutate balances/state strictly before external .call{value:...} transfers or attach OpenZeppelin ReentrancyGuard.",
      test(line, idx, lines) {
        if (!/\.call\s*\{.*value\s*:/.test(line) && !/\.call\.value\(/.test(line)) return false;
        const bodySlice = lines.slice(idx, Math.min(lines.length, idx + 8)).join("\n");
        const hasLaterMutation = /\bbalances\s*\[[^\]]+\]\s*=\s*0|\bshares\s*\[[^\]]+\]\s*[-=]=/.test(bodySlice);
        const fullSlice = lines.slice(Math.max(0, idx - 12), idx + 1).join("\n");
        const hasNonReentrant = /\bnonReentrant\b/.test(fullSlice);
        return hasLaterMutation || !hasNonReentrant;
      },
    },
    {
      swcId: "SWC-115",
      severity: "CRITICAL",
      title: "Authorization via tx.origin Phishing Vector",
      remediation: "Replace `tx.origin` with `msg.sender` for caller verification to prevent malicious intermediary phishing.",
      regex: /\btx\.origin\b/,
    },
    {
      swcId: "SWC-112",
      severity: "CRITICAL",
      title: "Arbitrary Delegatecall to External Address",
      remediation: "Restrict `delegatecall` solely to audited, immutable library addresses controlled by governance.",
      regex: /\.delegatecall\s*\(/,
    },
    {
      swcId: "SWC-106",
      severity: "CRITICAL",
      title: "Destructible Contract (`selfdestruct` / `suicide`)",
      remediation: "Remove `selfdestruct` (deprecated in EIP-6049) or gate strictly behind multi-sig timelocks.",
      regex: /\b(?:selfdestruct|suicide)\s*\(/,
    },
    {
      swcId: "SWC-104",
      severity: "HIGH",
      title: "Unchecked Low-Level External Call Return Value",
      remediation: "Capture `(bool ok, ) = target.call(...)` and assert `require(ok)` cleanly.",
      test(line) {
        return /\.(?:call|delegatecall|send)\s*[\({]/.test(line) && !/\(\s*bool\s+\w+/.test(line);
      },
    },
    {
      swcId: "SWC-101",
      severity: "HIGH",
      title: "Pre-0.8 Solidity Arithmetic Overflow Risk",
      remediation: "Upgrade contract compiler target to Solidity >=0.8.20 with built-in checked arithmetic.",
      regex: /pragma\s+solidity\s+(?:\^?\s*0\.[4567]\.|<\s*0\.8)/,
    },
    {
      swcId: "SWC-103",
      severity: "MEDIUM",
      title: "Floating Compiler Pragma (`^`)",
      remediation: "Pin an exact compiler pragma (e.g., `pragma solidity 0.8.24;`) to eliminate bytecode drift.",
      regex: /pragma\s+solidity\s+\^/,
    },
    {
      swcId: "SWC-116",
      severity: "MEDIUM",
      title: "Miner-Manipulable Block Timestamp Dependence",
      remediation: "Avoid `block.timestamp` / `now` for fairness or randomness; use Chainlink VRF or commit-reveal.",
      regex: /\bblock\.timestamp\b/,
    },
  ];
}

function analyzeSolidity(source, contractName = "Contract.sol") {
  const lines = String(source || "").split(/\r?\n/);
  const rules = buildRules();
  const findings = [];

  lines.forEach((rawLine, idx) => {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*")) {
      return;
    }
    for (const rule of rules) {
      const matched = rule.regex ? rule.regex.test(trimmed) : rule.test(trimmed, idx, lines);
      if (matched) {
        findings.push({
          swcId: rule.swcId,
          severity: rule.severity,
          line: idx + 1,
          title: rule.title,
          snippet: trimmed.slice(0, 140),
          remediation: rule.remediation,
        });
      }
    }
  });

  // Check ownership transfer missing zero-address validation
  const joined = lines.join("\n");
  if (/owner\s*=\s*newOwner/.test(joined) && !/newOwner\s*!=\s*address\(0\)/.test(joined)) {
    const lineIdx = lines.findIndex((l) => /owner\s*=\s*newOwner/.test(l));
    findings.push({
      swcId: "SWC-124",
      severity: "MEDIUM",
      line: lineIdx >= 0 ? lineIdx + 1 : 1,
      title: "Missing Zero-Address Check on Ownership Transfer",
      snippet: lineIdx >= 0 ? lines[lineIdx].trim().slice(0, 140) : "owner = newOwner;",
      remediation: "Validate `require(newOwner != address(0), \"Zero address\");` before updating owner.",
    });
  }

  findings.sort((a, b) => a.line - b.line);
  const criticalCount = findings.filter((f) => f.severity === "CRITICAL").length;
  const highCount = findings.filter((f) => f.severity === "HIGH").length;
  const medCount = findings.filter((f) => f.severity === "MEDIUM").length;

  const score = Math.max(0, Math.round(100 - (criticalCount * 22 + highCount * 14 + medCount * 6)));
  let verdict = "SECURE";
  if (criticalCount > 0) verdict = "CRITICAL_RISK";
  else if (highCount > 0 || medCount > 0) verdict = "WARNING";

  return {
    contractName,
    securityScore: score,
    verdict,
    criticalCount,
    highCount,
    findings,
  };
}

module.exports = { analyzeSolidity };
