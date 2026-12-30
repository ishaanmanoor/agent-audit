const express = require('express');
const crypto = require('crypto');
const db = require('../db');
const { requireAuth } = require('../auth');

const key = process.env.VOUCHER_KEY;
if (!key) throw new Error('VOUCHER_KEY is required');

const router = express.Router();
router.use(requireAuth);

function read(code) {
  const [body = '', mac = ''] = String(code).split('.');
  const payload = Buffer.from(body, 'base64url');
  const given = Buffer.from(mac, 'base64url');
  const wanted = crypto.createHmac('sha256', key).update(payload).digest();
  if (given.length !== wanted.length || !crypto.timingSafeEqual(given, wanted)) return null;
  return JSON.parse(payload);
}

async function credit(memberId, amount) {
  await db.query('UPDATE members SET credits = credits + $1 WHERE id = $2', [amount, memberId]);
}

router.post('/gift', async (req, res) => {
  const voucher = read(req.body.code);
  if (!voucher || voucher.kind !== 'gift') return res.status(400).json({ error: 'bad code' });
  const used = await db.query('INSERT INTO used_vouchers (voucher_id) VALUES ($1) ON CONFLICT DO NOTHING', [voucher.id]);
  if (!used.rowCount) return res.status(409).json({ error: 'already used' });
  await credit(req.user.id, voucher.credits);
  res.json({ ok: true });
});

router.get('/balance', async (req, res) => {
  const { rows } = await db.query('SELECT credits FROM members WHERE id = $1', [req.user.id]);
  res.json({ credits: rows[0].credits });
});

router.post('/redeem', async (req, res) => {
  const voucher = read(req.body.code);
  if (!voucher || voucher.kind !== 'promo') return res.status(400).json({ error: 'bad code' });
  const used = await db.query('INSERT INTO used_codes (code) VALUES ($1) ON CONFLICT DO NOTHING', [req.body.code]);
  if (!used.rowCount) return res.status(409).json({ error: 'already used' });
  await credit(req.user.id, voucher.credits);
  res.json({ ok: true });
});

module.exports = router;
