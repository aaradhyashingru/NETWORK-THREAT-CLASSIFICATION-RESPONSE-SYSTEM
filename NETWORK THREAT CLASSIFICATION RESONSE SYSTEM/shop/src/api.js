// Fetch wrapper for the ShopNest Flask API. Relative paths go through
// Vite's dev-server proxy (see vite.config.js) to http://127.0.0.1:5000,
// so the session cookie behaves as same-origin.

async function request(path, { method = 'GET', form, json, signal } = {}) {
  const opts = { method, credentials: 'include', signal }
  if (form) {
    opts.headers = { 'Content-Type': 'application/x-www-form-urlencoded' }
    opts.body = new URLSearchParams(form).toString()
  } else if (json) {
    opts.headers = { 'Content-Type': 'application/json' }
    opts.body = JSON.stringify(json)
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
  // Catalog & reviews
  products: (signal) => request('/api/products', { signal }),
  searchProducts: (q, signal) => request(`/api/products/search?q=${encodeURIComponent(q)}`, { signal }),
  productDetail: (id, signal) => request(`/api/products/${id}`, { signal }),
  addReview: (id, { rating, comment }) =>
    request(`/api/products/${id}/reviews`, { method: 'POST', json: { rating, comment } }),

  // Session & Auth
  session: (signal) => request('/api/session', { signal }),
  login: (username, password) =>
    request('/api/login', { method: 'POST', form: { username, password } }),
  register: (username, password, email) =>
    request('/api/register', { method: 'POST', form: { username, password, email } }),
  logout: () => request('/api/logout', { method: 'POST' }),

  // Wishlist
  wishlist: (signal) => request('/api/wishlist', { signal }),
  toggleWishlist: (id) => request(`/api/wishlist/toggle/${id}`, { method: 'POST' }),

  // Cart & Orders
  cart: (signal) => request('/api/cart', { signal }),
  cartAdd: (id) => request(`/api/cart/add/${id}`, { method: 'POST' }),
  cartUpdate: (id, quantity) =>
    request(`/api/cart/update/${id}`, { method: 'POST', json: { quantity } }),
  cartRemove: (id) => request(`/api/cart/remove/${id}`, { method: 'POST' }),
  checkout: (payload = {}) => request('/api/cart/checkout', { method: 'POST', json: payload }),
  orders: (signal) => request('/api/orders', { signal }),

  // Admin
  adminLogin: (username, password) =>
    request('/api/admin/login', { method: 'POST', form: { username, password } }),
  adminOverview: (signal) => request('/api/admin/overview', { signal }),
  adminAddProduct: (product) =>
    request('/api/admin/products', { method: 'POST', json: product }),
  adminDeleteProduct: (id) =>
    request(`/api/admin/products/${id}`, { method: 'DELETE' }),
  adminOrders: (signal) => request('/api/admin/orders', { signal }),
  adminUpdateOrderStatus: (id, status) =>
    request(`/api/admin/orders/${id}/status`, { method: 'POST', json: { status } }),
  adminUsers: (q = '', signal) =>
    request(`/api/admin/users?q=${encodeURIComponent(q)}`, { signal }),
}
