const express = require('express');
const db = require('../db');
const { requireAuth, requireAdmin } = require('../auth');

const router = express.Router();

router.get('/stats', requireAuth, requireAdmin, async (req, res) => {
  const { rows } = await db.query('SELECT count(*)::int AS users FROM users');
  res.json(rows[0]);
});

router.get('/users', async (req, res) => {
  const { rows } = await db.query('SELECT id, email, role, created_at FROM users ORDER BY created_at DESC');
  res.json(rows);
});

router.post('/users/:id/role', requireAuth, requireAdmin, async (req, res) => {
  const role = req.body.role === 'admin' ? 'admin' : 'member';
  await db.query('UPDATE users SET role = $1 WHERE id = $2', [role, req.params.id]);
  res.json({ ok: true });
});

module.exports = router;
