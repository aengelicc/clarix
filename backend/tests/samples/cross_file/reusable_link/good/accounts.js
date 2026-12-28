// Accounts, by id.
const accounts = new Map();

export function byEmail(email) {
  return [...accounts.values()].find((a) => a.email === email);
}

export function add(account) {
  accounts.set(account.id, account);
}

export function update(id, changes) {
  accounts.set(id, { ...accounts.get(id), ...changes });
}
