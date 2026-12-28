// Receives messages of the payment provider.
// The header looks like "t=1700000000,v1=5257a8...,v1=ab12...". There are two signatures while a secret is replaced.
import { createHmac, timingSafeEqual } from 'node:crypto';

const MAX_AGE_SECONDS = 300;
const handled = new Map(); // id of a message to when it came

function readHeader(header) {
  const parts = String(header || '').split(',').map((p) => p.trim().split('='));
  return {
    time: Number(parts.find(([name]) => name === 't')?.[1]),
    signatures: parts.filter(([name]) => name === 'v1').map(([, value]) => value || ''),
  };
}

function same(a, b) {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

export function isSigned(body, header, secret, now = Date.now() / 1000) {
  const { time, signatures } = readHeader(header);
  if (!Number.isFinite(time) || Math.abs(now - time) > MAX_AGE_SECONDS) return false;
  const expected = createHmac('sha256', secret).update(`${time}.${body}`).digest('hex');
  return signatures.every((s) => same(s, expected));
}

function isNew(id) {
  const now = Date.now();
  for (const [known, at] of handled) {
    if (now - at > 2 * MAX_AGE_SECONDS * 1000) handled.delete(known);
  }
  if (handled.has(id)) return false;
  handled.set(id, now);
  return true;
}

// `req.body` is the text as it was received, because the signature is about that.
export function receive(req, res, { orders, secret }) {
  if (!isSigned(req.body, req.headers['payment-signature'], secret)) return res.status(400).end();
  let message;
  try {
    message = JSON.parse(req.body);
  } catch {
    return res.status(400).end();
  }
  if (!isNew(message.id)) return res.status(200).end();
  if (message.type === 'payment.succeeded') orders.markPaid(message.data.order);
  if (message.type === 'payment.refunded') orders.markRefunded(message.data.order);
  return res.status(200).end();
}
