// Accounts, by id. This example keeps them in memory, in place of a database.
const accounts = new Map();

export function byEmail(email) {
  return [...accounts.values()].find((a) => a.email.toLowerCase() === String(email).toLowerCase());
}

export function byId(id) {
  return accounts.get(id);
}

export function add(account) {
  accounts.set(account.id, account);
}

export function update(id, changes) {
  if (accounts.has(id)) accounts.set(id, { ...accounts.get(id), ...changes });
}
