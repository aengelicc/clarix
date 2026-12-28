// Another email address for an account. The link goes to the new address.
import { byEmail, byId, update } from './accounts.js';
import { sendLink } from './mail.js';
import { create, look, take } from './tokens.js';

export async function askForEmail(req, res) {
  const { email } = req.body;
  if (!byEmail(email)) await sendLink(email, '/email', create('email', { id: req.account.id, email, password: req.account.password }));
  res.json({ sent: true });
}

export function showEmail(req, res) {
  const data = look('email', req.query.token);
  res.json(data ? { email: data.email } : { error: 'This link does not work any more.' });
}

export function confirmEmail(req, res) {
  const data = take('email', req.body.token);
  // Someone who chose a new password in the meantime does not want what was asked for before.
  if (!data || byEmail(data.email) || byId(data.id)?.password !== data.password) return res.status(400).json({ error: 'This link does not work any more.' });
  update(data.id, { email: data.email });
  return res.json({ changed: true });
}
