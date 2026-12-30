const jwt = require('jsonwebtoken');

const secret = process.env.JWT_SECRET;
if (!secret) throw new Error('JWT_SECRET is required');

function sign(member) {
  return jwt.sign({ sub: member.id }, secret, { algorithm: 'HS256', expiresIn: '1h' });
}

function requireAuth(req, res, next) {
  const token = (req.headers.authorization || '').replace(/^Bearer /, '');
  try {
    req.user = { id: jwt.verify(token, secret, { algorithms: ['HS256'] }).sub };
  } catch {
    return res.status(401).json({ error: 'sign in' });
  }
  next();
}

module.exports = { sign, requireAuth };
