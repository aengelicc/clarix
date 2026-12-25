const TOKEN_KEY = 'clarix_access_token';

// Kept for this browser tab only.
export const getAccessToken = () => sessionStorage.getItem(TOKEN_KEY) || '';

export function setAccessToken(token) {
  if (token) sessionStorage.setItem(TOKEN_KEY, token);
  else sessionStorage.removeItem(TOKEN_KEY);
}

export function apiFetch(path, options = {}) {
  const token = getAccessToken();
  const headers = { ...options.headers };
  if (options.body) headers['Content-Type'] = 'application/json';
  if (token) headers.Authorization = `Bearer ${token}`;
  return fetch(`/api${path}`, { ...options, headers });
}

export async function errorMessage(response, fallback) {
  const body = await response.json().catch(() => ({}));
  const detail = body.detail || body.error;
  return typeof detail === 'string' ? detail : fallback;
}

export async function requestJson(path, options) {
  const response = await apiFetch(path, options);
  if (!response.ok) throw new Error(await errorMessage(response, `Server error ${response.status}`));
  return response.status === 204 ? null : response.json();
}
