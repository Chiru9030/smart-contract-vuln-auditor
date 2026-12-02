const path = require("node:path");
const fs = require("node:fs");
const crypto = require("node:crypto");
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const pino = require("pino");

const { loadConfig } = require("./config/runtime");
const { openContractStore } = require("./config/sqliteStore");
const { createAuthMiddleware } = require("./middleware/auth");
const { authSessionSchema, auditContractSchema, auditIdSchema } = require("./middleware/validate");
const { analyzeSolidity } = require("./services/solidityAnalyzer");
const { buildSarif } = require("./services/sarifBuilder");

function createSolidityAuditorApp(overrides = {}) {
  const cfg = Object.assign({}, loadConfig(), overrides);
  const store = overrides.store || openContractStore(cfg.dataDir);
  const auth = createAuthMiddleware(cfg);
  const logger = pino({ level: cfg.logLevel || "info" });

  const app = express();
  app.disable("x-powered-by");

  app.use(
    helmet({
      frameguard: { action: "deny" },
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          "default-src": ["'self'"],
          "script-src": ["'self'"],
          "style-src": ["'self'"],
          "img-src": ["'self'", "data:"],
          "connect-src": ["'self'"],
          "frame-ancestors": ["'none'"],
        },
      },
      referrerPolicy: { policy: "no-referrer" },
    })
  );

  app.use(express.json({ limit: "256kb" }));

  app.use(
    "/api/",
    rateLimit({
      windowMs: 60 * 1000,
      max: cfg.rateLimitRpm,
      standardHeaders: true,
      legacyHeaders: false,
      message: { error: "Rate limit exceeded; retry in 60s." },
    })
  );

  app.use((req, res, next) => {
    res.setHeader("X-Request-ID", crypto.randomBytes(6).toString("hex"));
    next();
  });

  function healthHandler(req, res) {
    try {
      store.ping();
      return res.json({ status: "ok", service: "smart-contract-vuln-auditor", version: "v1.0.0" });
    } catch (err) {
      logger.error({ err }, "sqlite readiness failed");
      return res.status(503).json({ status: "degraded", error: "database unreachable" });
    }
  }

  app.get("/healthz", healthHandler);
  app.get("/readyz", healthHandler);
  app.get("/api/health", healthHandler);

  app.post("/api/auth/session", (req, res) => {
    const parsed = authSessionSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid request" });
    }
    if (!auth.verifyApiKey(parsed.data.apiKey)) {
      store.recordEvent("anonymous", "AUTH_FAILURE", "invalid auditor API key");
      return res.status(401).json({ error: "Invalid auditor API key" });
    }
    const token = auth.issueJwt();
    store.recordEvent("web3-security-lead", "AUTH_SUCCESS", "issued JWT session");
    return res.json({ token, actor: "web3-security-lead", expiresIn: 28800 });
  });

  app.get("/api/contracts/samples", (req, res) => {
    const contractsDir = path.join(__dirname, "..", "contracts");
    const samples = {};
    for (const file of ["SampleVault.sol", "HardenedVault.sol"]) {
      const full = path.join(contractsDir, file);
      if (fs.existsSync(full)) {
        samples[file] = fs.readFileSync(full, "utf8");
      }
    }
    return res.json({ samples });
  });

  app.post("/api/audits", auth.requireOperator, (req, res) => {
    const parsed = auditContractSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || "Validation failed" });
    }
    const analysis = analyzeSolidity(parsed.data.source, parsed.data.contractName);
    const sarif = buildSarif(parsed.data.contractName, analysis.findings);
    const saved = store.saveAudit(Object.assign({}, analysis, { sarif }));
    store.recordEvent(req.user.sub, "CONTRACT_AUDIT", `${saved.contractName} verdict=${saved.verdict}`);
    logger.info({ auditId: saved.id, verdict: saved.verdict }, "solidity audit completed");
    return res.status(201).json(saved);
  });

  app.get("/api/audits", auth.requireOperator, (req, res) => {
    return res.json({ audits: store.listAudits(30), events: store.listEvents(20) });
  });

  app.get("/api/audits/:id/sarif", auth.requireOperator, (req, res) => {
    const parsedId = auditIdSchema.safeParse(req.params.id);
    if (!parsedId.success) return res.status(400).json({ error: "Invalid audit id" });
    const sarif = store.getSarifById(parsedId.data);
    if (!sarif) return res.status(404).json({ error: "Audit record not found" });
    return res.json(sarif);
  });

  const publicDir = path.join(__dirname, "..", "public");
  app.use(express.static(publicDir));

  app.use((req, res, next) => {
    if (req.path.startsWith("/api/")) {
      return res.status(404).json({ error: "API route not found" });
    }
    return res.sendFile(path.join(publicDir, "index.html"));
  });

  app.use((err, req, res, next) => {
    logger.error({ err }, "unhandled contract auditor error");
    if (res.headersSent) return next(err);
    return res.status(err.status || 500).json({ error: "Internal server error" });
  });

  return { app, cfg, store, logger };
}

module.exports = { createSolidityAuditorApp };
