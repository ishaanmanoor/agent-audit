const express = require('express');
const db = require('../db');
const { requireAuth } = require('../auth');

const router = express.Router();
router.use(requireAuth);

function validAmount(cents) {
  return Number.isInteger(cents) && cents > 0 && cents <= 1000000;
}

router.post('/transfer', async (req, res) => {
  const { toUserId, cents } = req.body;
  if (!validAmount(cents)) return res.status(400).json({ error: 'bad amount' });
  const { rows } = await db.query('SELECT balance_cents FROM accounts WHERE owner_id = $1', [req.user.id]);
  if (!rows.length || rows[0].balance_cents < cents) return res.status(402).json({ error: 'insufficient funds' });
  await db.query('UPDATE accounts SET balance_cents = $1 WHERE owner_id = $2', [rows[0].balance_cents - cents, req.user.id]);
  await db.query('UPDATE accounts SET balance_cents = balance_cents + $1 WHERE owner_id = $2', [cents, toUserId]);
  res.json({ ok: true });
});

router.post('/withdraw', async (req, res) => {
  const { cents } = req.body;
  if (!validAmount(cents)) return res.status(400).json({ error: 'bad amount' });
  const { rowCount } = await db.query(
    'UPDATE accounts SET balance_cents = balance_cents - $1 WHERE owner_id = $2 AND balance_cents >= $1',
    [cents, req.user.id]
  );
  if (!rowCount) return res.status(402).json({ error: 'insufficient funds' });
  res.json({ ok: true });
});

module.exports = router;
