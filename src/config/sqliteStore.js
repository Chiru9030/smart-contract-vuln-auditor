const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { DatabaseSync } = require("node:sqlite");

function openContractStore(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true });
  const dbPath = path.join(dataDir, "solidity_audits.db");
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS contract_audits (
      id TEXT PRIMARY KEY,
      contract_name TEXT NOT NULL,
      security_score REAL NOT NULL,
      verdict TEXT NOT NULL,
      critical_count INTEGER NOT NULL,
      high_count INTEGER NOT NULL,
      findings_count INTEGER NOT NULL,
      sarif_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_contract_audits_created ON contract_audits(created_at DESC);

    CREATE TABLE IF NOT EXISTS contract_findings (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      audit_id TEXT NOT NULL,
      swc_id TEXT NOT NULL,
      severity TEXT NOT NULL,
      line_number INTEGER NOT NULL,
      title TEXT NOT NULL,
      snippet TEXT NOT NULL DEFAULT '',
      remediation TEXT NOT NULL,
      FOREIGN KEY (audit_id) REFERENCES contract_audits(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS audit_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      actor TEXT NOT NULL,
      action TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );
  `);

  function saveAudit(entry) {
    const id = "sol-" + crypto.randomBytes(6).toString("hex");
    const createdAt = new Date().toISOString();

    db.prepare(`
      INSERT INTO contract_audits (
        id, contract_name, security_score, verdict,
        critical_count, high_count, findings_count, sarif_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      entry.contractName,
      entry.securityScore,
      entry.verdict,
      entry.criticalCount,
      entry.highCount,
      entry.findings.length,
      JSON.stringify(entry.sarif),
      createdAt
    );

    const insFinding = db.prepare(`
      INSERT INTO contract_findings (audit_id, swc_id, severity, line_number, title, snippet, remediation)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    for (const f of entry.findings) {
      insFinding.run(id, f.swcId, f.severity, f.line, f.title, f.snippet || "", f.remediation);
    }

    return Object.assign({ id, createdAt }, entry);
  }

  function listAudits(limit = 30) {
    const rows = db.prepare(`
      SELECT id, contract_name, security_score, verdict, critical_count, high_count, findings_count, created_at
      FROM contract_audits ORDER BY created_at DESC LIMIT ?
    `).all(limit);

    const findStmt = db.prepare(`
      SELECT swc_id AS swcId, severity, line_number AS line, title, snippet, remediation
      FROM contract_findings WHERE audit_id = ? ORDER BY line_number ASC
    `);
    return rows.map((r) => Object.assign({}, r, { findings: findStmt.all(r.id) }));
  }

  function getSarifById(id) {
    const row = db.prepare("SELECT sarif_json FROM contract_audits WHERE id = ?").get(id);
    if (!row) return null;
    return JSON.parse(row.sarif_json);
  }

  function recordEvent(actor, action, detail) {
    db.prepare("INSERT INTO audit_events (actor, action, detail, created_at) VALUES (?, ?, ?, ?)")
      .run(actor, action, detail, new Date().toISOString());
  }

  function listEvents(limit = 30) {
    return db.prepare("SELECT id, actor, action, detail, created_at FROM audit_events ORDER BY id DESC LIMIT ?").all(limit);
  }

  function ping() {
    db.prepare("SELECT 1 AS ok").get();
  }

  function close() {
    db.close();
  }

  return { dbPath, saveAudit, listAudits, getSarifById, recordEvent, listEvents, ping, close };
}

module.exports = { openContractStore };
