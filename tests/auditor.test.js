const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const events = require("node:events");

const { createSolidityAuditorApp } = require("../src/app");
const { analyzeSolidity } = require("../src/services/solidityAnalyzer");
const { openContractStore } = require("../src/config/sqliteStore");

async function startServer(app) {
  const server = app.listen(0, "127.0.0.1");
  await events.once(server, "listening");
  return { server, baseUrl: `http://127.0.0.1:${server.address().port}` };
}

test("Solidity SWC analyzer flags Reentrancy/tx.origin/delegatecall and clears HardenedVault", () => {
  const sample = fs.readFileSync(path.join(__dirname, "..", "contracts", "SampleVault.sol"), "utf8");
  const vulnRep = analyzeSolidity(sample, "SampleVault.sol");
  const swcs = new Set(vulnRep.findings.map((f) => f.swcId));
  assert.equal(vulnRep.verdict, "CRITICAL_RISK");
  assert.ok(swcs.has("SWC-107"));
  assert.ok(swcs.has("SWC-115"));
  assert.ok(swcs.has("SWC-112"));
  assert.ok(swcs.has("SWC-104"));
  assert.ok(swcs.has("SWC-116"));

  const hardened = fs.readFileSync(path.join(__dirname, "..", "contracts", "HardenedVault.sol"), "utf8");
  const cleanRep = analyzeSolidity(hardened, "HardenedVault.sol");
  assert.equal(cleanRep.verdict, "SECURE");
  assert.equal(cleanRep.securityScore, 100);
});

test("Contract auditor REST API enforces auth, SARIF export, and SQLite durability", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sol-audit-test-"));
  const apiKey = "test-solidity-auditor-key-32-chars!";
  const { app, store } = createSolidityAuditorApp({
    dataDir: tmpDir,
    auditorApiKey: apiKey,
    jwtSecret: "test-solidity-jwt-secret-32-chars!",
    logLevel: "silent",
  });
  const { server, baseUrl } = await startServer(app);
  let closed = false;

  try {
    const h = await fetch(`${baseUrl}/readyz`);
    assert.equal(h.status, 200);
    assert.equal(h.headers.get("x-frame-options"), "DENY");

    assert.equal((await fetch(`${baseUrl}/api/audits`)).status, 401);

    const authRes = await fetch(`${baseUrl}/api/auth/session`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ apiKey }),
    });
    assert.equal(authRes.status, 200);
    const { token } = await authRes.json();

    const sample = fs.readFileSync(path.join(__dirname, "..", "contracts", "SampleVault.sol"), "utf8");
    const postRes = await fetch(`${baseUrl}/api/audits`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ contractName: "SampleVault.sol", source: sample }),
    });
    assert.equal(postRes.status, 201);
    const created = await postRes.json();
    assert.match(created.id, /^sol-[a-f0-9]{12}$/);

    const sarifRes = await fetch(`${baseUrl}/api/audits/${created.id}/sarif`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(sarifRes.status, 200);
    const sarif = await sarifRes.json();
    assert.equal(sarif.version, "2.1.0");
    assert.ok(sarif.runs[0].results.length >= 5);

    store.close();
    closed = true;
    const reopened = openContractStore(tmpDir);
    assert.equal(reopened.listAudits().length, 1);
    reopened.close();
  } finally {
    if (!closed) store.close();
    server.closeAllConnections();
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
