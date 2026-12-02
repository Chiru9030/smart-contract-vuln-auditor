const { z } = require("zod");

const authSessionSchema = z.object({
  apiKey: z.string().trim().min(8).max(256),
});

const auditContractSchema = z.object({
  contractName: z.string().trim().min(2).max(120).optional().default("Contract.sol"),
  source: z.string().min(10).max(200000),
});

const auditIdSchema = z.string().trim().regex(/^sol-[a-f0-9]{12}$/, "Invalid audit ID");

module.exports = { authSessionSchema, auditContractSchema, auditIdSchema };
