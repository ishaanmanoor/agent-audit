const express = require('express');
const cors = require('cors');
const notes = require('./routes/notes');
const search = require('./routes/search');
const admin = require('./routes/admin');
const tools = require('./routes/tools');
const users = require('./routes/users');

const app = express();

app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '100kb' }));

app.get('/health', (req, res) => res.json({ ok: true }));

app.use('/api/notes', notes);
app.use('/api/search', search);
app.use('/api/admin', admin);
app.use('/api/tools', tools);
app.use('/api/users', users);
app.use('/api/wallet', require('./routes/wallet'));

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'internal error' });
});

app.listen(process.env.PORT || 3000);
