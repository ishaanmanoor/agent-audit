const express = require('express');
const bcrypt = require('bcrypt');
const db = require('../db');
const { sign, requireAuth } = require('../auth');
const { loginLimit, memberLimit } = require('../limits');

const router = express.Router();

async function passwordMatches(id, password) {
  const { rows } = await db.query('SELECT password_hash FROM members WHERE id = $1', [id]);
  return rows.length > 0 && bcrypt.compare(String(password), rows[0].password_hash);
}

router.post('/close', requireAuth, memberLimit, async (req, res) => {
  if (!(await passwordMatches(req.user.id, req.body.password))) return res.status(403).json({ error: 'wrong password' });
  await db.query('DELETE FROM members WHERE id = $1', [req.user.id]);
  res.json({ ok: true });
});

router.post('/login', loginLimit, async (req, res) => {
  const email = String(req.body.email).trim().toLowerCase();
  const { rows } = await db.query('SELECT id FROM members WHERE email = $1', [email]);
  if (!rows.length || !(await passwordMatches(rows[0].id, req.body.password))) {
    return res.status(401).json({ error: 'wrong email or password' });
  }
  res.json({ token: sign(rows[0]) });
});

router.post('/email', requireAuth, async (req, res) => {
  if (!(await passwordMatches(req.user.id, req.body.password))) return res.status(403).json({ error: 'wrong password' });
  const email = String(req.body.email).trim().toLowerCase();
  await db.query('UPDATE members SET email = $1 WHERE id = $2', [email, req.user.id]);
  res.json({ ok: true });
});

module.exports = router;
