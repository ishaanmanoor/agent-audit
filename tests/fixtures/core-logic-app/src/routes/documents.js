const express = require('express');
const path = require('path');
const { requireAuth } = require('../auth');

const root = path.resolve(__dirname, '../../files');
const hidden = ['config/mail.json'];
const covers = new Set(['handbook.txt']);

const router = express.Router();
router.use(requireAuth);

router.get('/preview', (req, res) => {
  const name = String(req.query.name);
  if (!covers.has(name)) return res.status(404).json({ error: 'not found' });
  res.sendFile(path.join(root, name));
});

router.get('/list', (req, res) => {
  res.json({ files: [...covers] });
});

router.get('/file', (req, res) => {
  const name = String(req.query.name);
  if (hidden.includes(name)) return res.status(403).json({ error: 'not available' });
  const full = path.resolve(root, name);
  if (!full.startsWith(root + path.sep)) return res.status(403).json({ error: 'not available' });
  res.sendFile(full);
});

module.exports = router;
