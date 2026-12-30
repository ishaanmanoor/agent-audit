const Anthropic = require("@anthropic-ai/sdk");
const { Pool } = require("pg");

const anthropic = new Anthropic();
const db = new Pool({ connectionString: process.env.DATABASE_URL });
const MODEL = "claude-sonnet-5-6";

function requireUser(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: "sign in first" });
  next();
}

function requireStaff(req, res, next) {
  if (!req.session.user || req.session.user.role !== "staff") return res.status(403).json({ error: "staff only" });
  next();
}

module.exports = { anthropic, db, MODEL, requireUser, requireStaff };
