const db = require("./db");

async function findOrCreateBySubject(issuer, subject, profile) {
  const existing = await db.users.findOne({ issuer, subject });
  if (existing) return existing;
  return db.users.insert({ issuer, subject, email: profile.email, name: profile.name });
}

async function findByEmail(email) {
  return db.users.findOne({ email });
}

module.exports = { findOrCreateBySubject, findByEmail };
