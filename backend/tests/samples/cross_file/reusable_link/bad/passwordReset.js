// A new password for someone who forgot theirs.
import { byEmail, update } from './accounts.js';
import { hash } from './passwords.js';
import { sendLink } from './mail.js';
import { create, look, take } from './tokens.js';

export async function askForReset(req, res) {
  const account = byEmail(req.body.email);
  if (account) await sendLink(account.email, '/reset', create('reset', { id: account.id }));
  res.json({ sent: true });
}

export function showReset(req, res) {
  res.json({ valid: look('reset', req.query.token) !== null });
}

export async function resetPassword(req, res) {
  const data = take('reset', req.body.token);
  if (!data) return res.status(400).json({ error: 'This link does not work any more.' });
  update(data.id, { password: await hash(req.body.password) });
  return res.json({ changed: true });
}
