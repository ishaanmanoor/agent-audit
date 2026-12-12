const express = require('express');
const path = require('path');
const { exec, execFile } = require('child_process');
const { requireAuth } = require('../auth');

const router = express.Router();
router.use(requireAuth);

const EXPORT_DIR = path.join(__dirname, '..', '..', 'exports');
const UPLOAD_DIR = path.join(__dirname, '..', '..', 'uploads');

router.post('/export', (req, res) => {
  const name = req.body.name || 'notes';
  exec(`tar -czf ${EXPORT_DIR}/${name}.tgz -C ${UPLOAD_DIR} ${req.user.id}`, (err) => {
    if (err) return res.status(500).json({ error: 'export failed' });
    res.json({ file: `${name}.tgz` });
  });
});

router.get('/version', (req, res) => {
  execFile('git', ['rev-parse', '--short', 'HEAD'], (err, stdout) => {
    res.json({ version: err ? 'unknown' : stdout.trim() });
  });
});

router.get('/preview', async (req, res) => {
  const response = await fetch(req.query.url);
  const text = await response.text();
  res.json({ status: response.status, snippet: text.slice(0, 500) });
});

router.get('/avatar/:user', async (req, res) => {
  const url = 'https://avatars.example.com/' + encodeURIComponent(req.params.user) + '.png';
  const response = await fetch(url);
  res.type('png').send(Buffer.from(await response.arrayBuffer()));
});

router.get('/files/:name', (req, res) => {
  res.sendFile(path.join(UPLOAD_DIR, req.user.id, req.query.sub || '', req.params.name));
});

router.get('/download/:name', (req, res) => {
  res.sendFile(req.params.name, { root: path.join(UPLOAD_DIR, req.user.id) });
});

module.exports = router;
