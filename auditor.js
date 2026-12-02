const fs = require("node:fs");
const path = require("node:path");
const { analyzeSolidity } = require("./src/services/solidityAnalyzer");
const { buildSarif } = require("./src/services/sarifBuilder");

const args = process.argv.slice(2);
if (args[0] === "serve") {
  require("./server");
} else {
  const targetArg = args.find((a) => !a.startsWith("--")) || path.join(__dirname, "contracts", "SampleVault.sol");
  const sarifMode = args.includes("--sarif");
  if (!fs.existsSync(targetArg)) {
    process.stderr.write(`Contract file not found: ${targetArg}\n`);
    process.exit(2);
  }
  const source = fs.readFileSync(targetArg, "utf8");
  const report = analyzeSolidity(source, path.basename(targetArg));
  const out = sarifMode ? buildSarif(path.basename(targetArg), report.findings) : report;
  process.stdout.write(JSON.stringify(out, null, 2) + "\n");
  process.exit(report.criticalCount > 0 ? 1 : 0);
}
