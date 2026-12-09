// Thin fetch wrapper for the VaultBank Flask API. Relative paths go
// through Vite's dev-server proxy (see vite.config.js) to
// http://127.0.0.1:5000, so the session cookie behaves as same-origin.

async function request(path, { method = 'GET', form, signal } = {}) {
  const opts = { method, credentials: 'include', signal }
  if (form) {
    opts.headers = { 'Content-Type': 'application/x-www-form-urlencoded' }
    opts.body = new URLSearchParams(form).toString()
  }

  const res = await fetch(path, opts)
  let data = null
  try {
    data = await res.json()
  } catch {
    // no/invalid body -- leave data null
  }

  if (!res.ok) {
    const err = new Error(`${path} -> ${res.status}`)
    err.status = res.status
    err.data = data
    throw err
  }
  return data
}

export const api = {
  overview: (signal) => request('/api/overview', { signal }),
  accounts: (signal) => request('/api/accounts', { signal }),
  transactions: (limit = 50, signal) => request(`/api/transactions?limit=${limit}`, { signal }),
  searchTransactions: (q, signal) =>
    request(`/api/transactions/search?q=${encodeURIComponent(q)}`, { signal }),
  transfer: ({ from_account_id, recipient, amount, note, category }) =>
    request('/api/transfers', {
      method: 'POST',
      form: { from_account_id, recipient, amount, note, category },
    }),

  // Auth & session
  session: (signal) => request('/api/session', { signal }),
  login: (username, password) =>
    request('/api/login', { method: 'POST', form: { username, password } }),
  logout: () => request('/api/logout', { method: 'POST' }),

  // Legacy / simulator-compatible endpoints
  products: (signal) => request('/api/products', { signal }),
  searchProducts: (q, signal) =>
    request(`/api/products/search?q=${encodeURIComponent(q)}`, { signal }),
}
