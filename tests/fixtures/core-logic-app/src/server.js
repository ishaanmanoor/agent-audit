const express = require('express');

const app = express();
app.use(express.json({ limit: '10kb' }));

app.use('/account', require('./routes/account'));
app.use('/vouchers', require('./routes/vouchers'));
app.use('/documents', require('./routes/documents'));

app.listen(process.env.PORT || 3000, '::');
