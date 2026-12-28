// Inviting people. They choose a password when they accept.
import { randomUUID } from 'node:crypto';
import { add } from './accounts.js';
import { hash } from './passwords.js';
import { create, take } from './tokens.js';
import { sendLink } from './mail.js';

export async function invite(req, res) {
  if (!req.account.admin) return res.status(403).end();
  await sendLink(req.body.email, '/join', create('invite', { email: req.body.email }));
  return res.json({ sent: true });
}

export async function acceptInvitation(req, res) {
  const data = take('invite', req.body.token);
  if (!data) return res.status(400).json({ error: 'This link does not work any more.' });
  add({ id: randomUUID(), email: data.email, password: await hash(req.body.password), admin: false });
  return res.json({ joined: true });
}
