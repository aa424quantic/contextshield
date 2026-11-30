export async function api<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  const response = await fetch('/api' + path, { method, credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-ContextShield': '1' }, body: body === undefined ? undefined : JSON.stringify(body) });
  if (!response.ok) throw new Error(response.status === 401 ? 'Sign in to continue.' : `Request failed (${response.status}). Check your permissions and input.`);
  return response.status === 204 ? undefined as T : await response.json() as T;
}
