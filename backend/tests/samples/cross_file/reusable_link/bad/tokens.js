// Tokens in links that are sent by email. Kept in memory, as the accounts are.
import { randomBytes } from 'node:crypto';

const HOUR = 60 * 60 * 1000;
const tokens = new Map();

export function create(purpose, data) {
  const token = randomBytes(32).toString('hex');
  tokens.set(token, { purpose, data, expires: Date.now() + HOUR });
  return token;
}

// What a link is about, to show it on a page before the person goes on.
export function look(purpose, token) {
  const found = tokens.get(token);
  if (!found || found.purpose !== purpose || found.expires < Date.now()) return null;
  return found.data;
}

export function take(purpose, token) {
  const data = look(purpose, token);
  if (data) tokens.delete(token);
  return data;
}
