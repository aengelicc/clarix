// Sessions of people who are signed in, kept in Redis.
import { createHash, randomBytes } from 'node:crypto';

const LENGTH_MINUTES = 30;
const COOKIE = 'session';

const keyOf = (token) => `session:${createHash('sha256').update(token).digest('hex')}`;

const minutesFromNow = (minutes) => Date.now() + minutes * 60 * 1000;

export async function startSession(redis, res, account) {
  const token = randomBytes(32).toString('base64url');
  const session = { account: account.id, ends: minutesFromNow(LENGTH_MINUTES) };
  await redis.set(keyOf(token), JSON.stringify(session));
  res.cookie(COOKIE, token, { httpOnly: true, secure: true, sameSite: 'lax' });
}

export async function currentSession(redis, req) {
  const token = req.cookies[COOKIE];
  if (!token) return null;
  const saved = await redis.get(keyOf(token));
  if (!saved) return null;
  const session = JSON.parse(saved);
  const now = Math.floor(Date.now() / 1000);
  if (session.ends <= now) {
    await redis.del(keyOf(token));
    return null;
  }
  return session;
}

export async function endSession(redis, req, res) {
  const token = req.cookies[COOKIE];
  if (token) await redis.del(keyOf(token));
  res.clearCookie(COOKIE);
}

export function requireSession(redis) {
  return async (req, res, next) => {
    try {
      req.session = await currentSession(redis, req);
    } catch (error) {
      return next(error);
    }
    return req.session ? next() : res.status(401).end();
  };
}
