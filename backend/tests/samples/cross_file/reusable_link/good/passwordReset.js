// A new password for someone who forgot theirs.
import { byEmail, byId, update } from './accounts.js';
import { hash, longEnough } from './passwords.js';
import { sendLink } from './mail.js';
import { create, look, take } from './tokens.js';

export async function askForReset(req, res) {
  const account = byEmail(req.body.email);
  if (account) await sendLink(account.email, '/reset', create('reset', { id: account.id, email: account.email }));
  res.json({ sent: true });
}

export function showReset(req, res) {
  res.json({ valid: look('reset', req.query.token) !== null });
}

export async function resetPassword(req, res) {
  if (!longEnough(req.body.password)) return res.status(400).json({ error: 'Use at least 12 characters.' });
  const password = await hash(req.body.password);
  const data = take('reset', req.body.token);
  // A link that was sent to an address from before does not count.
  if (!data || byId(data.id)?.email !== data.email) return res.status(400).json({ error: 'This link does not work any more.' });
  update(data.id, { password });
  return res.json({ changed: true });
}
