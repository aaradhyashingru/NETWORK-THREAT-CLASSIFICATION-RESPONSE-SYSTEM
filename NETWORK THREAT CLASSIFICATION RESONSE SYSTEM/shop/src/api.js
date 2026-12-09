// Thin fetch wrapper for the ShopNest Flask API. Relative paths go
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
  products: (signal) => request('/api/products', { signal }),
  searchProducts: (q, signal) => request(`/api/products/search?q=${encodeURIComponent(q)}`, { signal }),
  session: (signal) => request('/api/session', { signal }),
  login: (username, password) => request('/api/login', { method: 'POST', form: { username, password } }),
  logout: () => request('/api/logout', { method: 'POST' }),
  cart: (signal) => request('/api/cart', { signal }),
  cartAdd: (id) => request(`/api/cart/add/${id}`, { method: 'POST' }),
  checkout: () => request('/api/cart/checkout', { method: 'POST' }),
}
