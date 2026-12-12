const express = require('express');
const db = require('../db');
const { requireAuth } = require('../auth');

const router = express.Router();
router.use(requireAuth);

router.get('/', async (req, res) => {
  const limit = Math.min(Number(req.query.limit) || 20, 100);
  const { rows } = await db.query(
    'SELECT id, title, updated_at FROM notes WHERE owner_id = $1 ORDER BY updated_at DESC LIMIT $2',
    [req.user.id, limit]
  );
  res.json(rows);
});

router.get('/:id', async (req, res) => {
  const { rows } = await db.query('SELECT * FROM notes WHERE id = $1', [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: 'not found' });
  res.json(rows[0]);
});

router.put('/:id', async (req, res) => {
  const { title, body } = req.body;
  const { rows } = await db.query(
    'UPDATE notes SET title = $1, body = $2, updated_at = now() WHERE id = $3 AND owner_id = $4 RETURNING id',
    [String(title), String(body), req.params.id, req.user.id]
  );
  if (!rows.length) return res.status(404).json({ error: 'not found' });
  res.json({ id: rows[0].id });
});

router.delete('/:id', async (req, res) => {
  const { rows } = await db.query('SELECT owner_id FROM notes WHERE id = $1', [req.params.id]);
  if (!rows.length || rows[0].owner_id !== req.user.id) return res.status(404).json({ error: 'not found' });
  await db.query('DELETE FROM notes WHERE id = $1', [req.params.id]);
  res.status(204).end();
});

module.exports = router;
