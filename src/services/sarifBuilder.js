function toSarifLevel(severity) {
  if (severity === "CRITICAL" || severity === "HIGH") return "error";
  if (severity === "MEDIUM") return "warning";
  return "note";
}

function buildSarif(contractName, findings) {
  const rulesMap = new Map();
  const results = [];

  for (const f of findings) {
    if (!rulesMap.has(f.swcId)) {
      rulesMap.set(f.swcId, {
        id: f.swcId,
        name: f.title,
        shortDescription: { text: f.title },
        help: { text: f.remediation },
        properties: { tags: ["solidity", "web3", f.swcId] },
      });
    }
    results.push({
      ruleId: f.swcId,
      level: toSarifLevel(f.severity),
      message: { text: `${f.title}: ${f.remediation}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: contractName },
            region: { startLine: Math.max(1, f.line) },
          },
        },
      ],
    });
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Smart Contract Vuln Auditor",
            version: "1.0.0",
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}

module.exports = { buildSarif };
