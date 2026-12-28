import { randomBytes, scrypt } from 'node:crypto';
import { promisify } from 'node:util';

const derive = promisify(scrypt);

export function longEnough(password) {
  return typeof password === 'string' && password.length >= 12;
}

export async function hash(password) {
  if (!longEnough(password)) throw new Error('Use at least 12 characters.');
  const salt = randomBytes(16);
  return `${salt.toString('hex')}:${(await derive(password, salt, 64)).toString('hex')}`;
}
