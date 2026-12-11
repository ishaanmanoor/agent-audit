import { createHash } from 'node:crypto';

const TOKENS = new Map(); // sha256(token) -> userId, loaded at startup

export async function verifyAccessToken(token) {
  const userId = TOKENS.get(createHash('sha256').update(token).digest('hex'));
  if (!userId) throw new Error('invalid token');
  return { token, clientId: 'notes-app', scopes: ['notes'], extra: { userId } };
}

export function requireUser(extra) {
  const userId = extra?.authInfo?.extra?.userId;
  if (!userId) throw new Error('unauthorized');
  return userId;
}
