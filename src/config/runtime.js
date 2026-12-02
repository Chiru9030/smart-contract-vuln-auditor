const crypto = require("node:crypto");

function parseIntBounded(raw, fallback, min, max) {
  const n = Number.parseInt(String(raw || ""), 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

function loadConfig(env = process.env) {
  const host = (env.HOST || "0.0.0.0").trim();
  const port = parseIntBounded(env.PORT, 8080, 1, 65535);
  const dataDir = (env.DATA_DIR || "./data").trim();
  const auditorApiKey = (env.AUDITOR_API_KEY || "").trim() || crypto.randomBytes(24).toString("hex");
  const jwtSecret = (env.JWT_SECRET || "").trim() || crypto.randomBytes(32).toString("hex");
  const displayHost = host === "0.0.0.0" || host === "::" ? "127.0.0.1" : host;
  const appBaseUrl = (env.APP_BASE_URL || "").trim() || `http://${displayHost}:${port}`;

  return {
    host,
    port,
    dataDir,
    auditorApiKey,
    jwtSecret,
    rateLimitRpm: parseIntBounded(env.RATE_LIMIT_RPM, 120, 10, 2000),
    logLevel: (env.LOG_LEVEL || "info").trim().toLowerCase(),
    appBaseUrl,
  };
}

module.exports = { loadConfig };
