const crypto = require("node:crypto");

function b64u(val) {
  return Buffer.from(val).toString("base64url");
}

function timingMatch(a, b) {
  const ba = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  if (ba.length === 0 || ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function createAuthMiddleware(cfg) {
  const salt = crypto.randomBytes(16);
  const derivedHash = crypto.scryptSync(cfg.auditorApiKey, salt, 32);

  function verifyApiKey(candidate) {
    if (!candidate || typeof candidate !== "string") return false;
    const h = crypto.scryptSync(candidate.trim(), salt, 32);
    return crypto.timingSafeEqual(h, derivedHash) && timingMatch(candidate.trim(), cfg.auditorApiKey);
  }

  function issueJwt(sub = "web3-security-lead") {
    const hdr = b64u(JSON.stringify({ alg: "HS256", typ: "JWT" }));
    const pay = b64u(JSON.stringify({ sub, role: "admin", exp: Math.floor(Date.now() / 1000) + 28800 }));
    const sig = crypto.createHmac("sha256", cfg.jwtSecret).update(`${hdr}.${pay}`).digest("base64url");
    return `${hdr}.${pay}.${sig}`;
  }

  function verifyJwt(token) {
    const parts = String(token || "").split(".");
    if (parts.length !== 3) return null;
    const [hdr, pay, sig] = parts;
    const expSig = crypto.createHmac("sha256", cfg.jwtSecret).update(`${hdr}.${pay}`).digest("base64url");
    if (!timingMatch(sig, expSig)) return null;
    try {
      const parsed = JSON.parse(Buffer.from(pay, "base64url").toString("utf8"));
      if (typeof parsed.exp !== "number" || Math.floor(Date.now() / 1000) > parsed.exp) return null;
      return parsed;
    } catch {
      return null;
    }
  }

  function requireOperator(req, res, next) {
    const apiKey = req.get("X-API-Key");
    if (apiKey && verifyApiKey(apiKey)) {
      req.user = { sub: "api-key-auditor", role: "admin" };
      return next();
    }
    const authHdr = req.get("Authorization") || "";
    if (authHdr.toLowerCase().startsWith("bearer ")) {
      const claims = verifyJwt(authHdr.slice(7).trim());
      if (claims) {
        req.user = claims;
        return next();
      }
    }
    return res.status(401).json({ error: "Operator authentication required (Bearer JWT or X-API-Key)" });
  }

  return { verifyApiKey, issueJwt, requireOperator };
}

module.exports = { createAuthMiddleware };
