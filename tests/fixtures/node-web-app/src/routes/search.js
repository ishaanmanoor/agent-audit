const express = require('express');
const db = require('../db');
const { requireAuth } = require('../auth');

const router = express.Router();
router.use(requireAuth);

router.get('/', async (req, res) => {
  const term = req.query.q || '';
  const sql = "SELECT id, title FROM notes WHERE owner_id = '" + req.user.id + "' AND title ILIKE '%" + term + "%'";
  const { rows } = await db.query(sql);
  res.json(rows);
});

router.get('/tags', async (req, res) => {
  const prefix = String(req.query.prefix || '');
  const { rows } = await db.query(
    'SELECT DISTINCT tag FROM note_tags WHERE owner_id = $1 AND tag LIKE $2 LIMIT 50',
    [req.user.id, prefix.replace(/[%_]/g, '') + '%']
  );
  res.json(rows.map((r) => r.tag));
});

module.exports = router;
