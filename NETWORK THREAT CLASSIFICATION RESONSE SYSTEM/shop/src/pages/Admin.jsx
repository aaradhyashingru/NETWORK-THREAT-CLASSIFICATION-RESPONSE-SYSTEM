import { useState } from 'react'
import { api } from '../api.js'
import { useFetch } from '../hooks/useFetch.js'
import LoadingSpinner from '../components/LoadingSpinner.jsx'
import ServiceUnavailableBanner from '../components/ServiceUnavailableBanner.jsx'

const PRODUCT_SVGS = [
  '/products/headphones.svg',
  '/products/smartphone.svg',
  '/products/smartwatch.svg',
  '/products/backpack.svg',
  '/products/running-shoes.svg',
  '/products/denim-jacket.svg',
  '/products/tshirts.svg',
  '/products/cookware.svg',
  '/products/desk-lamp.svg',
  '/products/yoga-mat.svg',
  '/products/dumbbells.svg',
  '/products/novel.svg',
  '/products/wireless-mouse.svg',
  '/products/coffee-mugs.svg',
]

function AdminLoginCard({ onSuccess }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState(null)
  const [failedAttempts, setFailedAttempts] = useState(0)
  const [submitting, setSubmitting] = useState(false)

  async function handleSubmit(e) {
    e.preventDefault()
    setSubmitting(true)
    setError(null)
    try {
      await api.adminLogin(username, password)
      window.dispatchEvent(new Event('cart-updated'))
      window.dispatchEvent(new Event('wishlist-updated'))
      onSuccess()
    } catch (err) {
      if (err.status === 401 || err.status === 403) {
        if (err.data?.error && err.status === 403 && !err.data?.failed_attempts) {
          setError('Your IP has been blocked by NetGuard due to suspicious activity.')
        } else {
          setError(err.data?.error || 'Invalid admin credentials.')
          setFailedAttempts(err.data?.failed_attempts ?? failedAttempts + 1)
        }
      } else {
        setError('ShopNest is temporarily unreachable.')
      }
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="page page-narrow">
      <div className="auth-card">
        <h2>Admin Portal Sign-In</h2>
        <p className="auth-sub">Restricted store management area (monitored by NetGuard).</p>

        {failedAttempts > 0 && (
          <div className="alert alert-warning">
            <span>Failed admin attempts</span>
            <strong>{failedAttempts}</strong>
          </div>
        )}
        {error && <div className="alert alert-danger">{error}</div>}

        <form onSubmit={handleSubmit}>
          <label>
            Admin Username
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="admin"
              autoComplete="off"
            />
          </label>
          <label>
            Admin Password
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="off"
            />
          </label>
          <button type="submit" disabled={submitting}>
            {submitting ? 'Verifying…' : 'Sign in to Admin'}
          </button>
        </form>
      </div>
    </div>
  )
}

export default function Admin() {
  const [tab, setTab] = useState('overview')
  const [tick, setTick] = useState(0)
  const [userQuery, setUserQuery] = useState('')
  const [submittedUserQuery, setSubmittedUserQuery] = useState('')
  const [newProduct, setNewProduct] = useState({
    name: '',
    category: 'Electronics',
    price: '',
    stock: '25',
    image_url: '/products/headphones.svg',
    description: '',
  })
  const [prodMsg, setProdMsg] = useState(null)

  const { data: session, loading: sessLoading, error: sessErr } = useFetch(
    (signal) => api.session(signal),
    [tick]
  )

  const isAdmin = session?.role === 'admin'

  const { data: overview } = useFetch(
    (signal) => (isAdmin ? api.adminOverview(signal) : Promise.resolve(null)),
    [isAdmin, tick]
  )
  const { data: products } = useFetch(
    (signal) => (isAdmin ? api.products(signal) : Promise.resolve(null)),
    [isAdmin, tick]
  )
  const { data: ordersData } = useFetch(
    (signal) => (isAdmin ? api.adminOrders(signal) : Promise.resolve(null)),
    [isAdmin, tick]
  )
  const { data: usersData } = useFetch(
    (signal) => (isAdmin ? api.adminUsers(submittedUserQuery, signal) : Promise.resolve(null)),
    [isAdmin, submittedUserQuery, tick]
  )

  if (sessErr) return <div className="page"><ServiceUnavailableBanner /></div>
  if (sessLoading && !session) return <div className="page"><LoadingSpinner label="Checking access…" /></div>
  if (!isAdmin) return <AdminLoginCard onSuccess={() => setTick((n) => n + 1)} />

  const stats = overview?.stats

  async function handleAddProduct(e) {
    e.preventDefault()
    setProdMsg(null)
    try {
      await api.adminAddProduct(newProduct)
      setNewProduct({
        name: '',
        category: 'Electronics',
        price: '',
        stock: '25',
        image_url: '/products/headphones.svg',
        description: '',
      })
      setProdMsg('Product added to catalog.')
      setTick((n) => n + 1)
    } catch (err) {
      setProdMsg(err.data?.error || 'Could not add product.')
    }
  }

  async function handleDeleteProduct(id) {
    await api.adminDeleteProduct(id)
    setTick((n) => n + 1)
  }

  async function handleOrderStatus(id, status) {
    await api.adminUpdateOrderStatus(id, status)
    setTick((n) => n + 1)
  }

  function handleUserSearch(e) {
    e.preventDefault()
    setSubmittedUserQuery(userQuery)
  }

  return (
    <div className="page">
      <div className="admin-header">
        <div>
          <span className="hero-pill">Store Administration</span>
          <h2 className="section-title">ShopNest Admin Dashboard</h2>
        </div>
        <div className="admin-tabs">
          {['overview', 'products', 'orders', 'users'].map((t) => (
            <button
              key={t}
              type="button"
              className={`pill-btn ${tab === t ? 'active' : ''}`}
              onClick={() => setTab(t)}
            >
              {t.charAt(0).toUpperCase() + t.slice(1)}
            </button>
          ))}
        </div>
      </div>

      {tab === 'overview' && stats && (
        <>
          <div className="kpi-grid">
            <div className="kpi-card">
              <span>Total Revenue</span>
              <strong>₹{stats.revenue.toFixed(2)}</strong>
            </div>
            <div className="kpi-card">
              <span>Orders Placed</span>
              <strong>{stats.orders_count}</strong>
            </div>
            <div className="kpi-card">
              <span>Products</span>
              <strong>{stats.products_count}</strong>
            </div>
            <div className="kpi-card">
              <span>Registered Users</span>
              <strong>{stats.users_count}</strong>
            </div>
            <div className="kpi-card">
              <span>Customer Reviews</span>
              <strong>{stats.reviews_count}</strong>
            </div>
          </div>

          <h3 className="section-title">Recent Store Orders</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Order</th>
                  <th>Customer</th>
                  <th>Total</th>
                  <th>Status</th>
                  <th>Placed</th>
                </tr>
              </thead>
              <tbody>
                {(overview?.recent_orders || []).length === 0 ? (
                  <tr><td colSpan={5} className="empty">No orders placed yet.</td></tr>
                ) : (
                  overview.recent_orders.map((o) => (
                    <tr key={o.id}>
                      <td>#{o.id}</td>
                      <td>{o.username}</td>
                      <td>₹{o.total.toFixed(2)}</td>
                      <td><span className={`order-status status-${o.status.toLowerCase()}`}>{o.status}</span></td>
                      <td>{new Date(o.created_at * 1000).toLocaleString()}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </>
      )}

      {tab === 'products' && (
        <div className="admin-split">
          <form className="admin-form-card" onSubmit={handleAddProduct}>
            <h3>Add New Product</h3>
            {prodMsg && <div className="alert alert-warning">{prodMsg}</div>}
            <label>
              Name
              <input
                type="text"
                value={newProduct.name}
                onChange={(e) => setNewProduct({ ...newProduct, name: e.target.value })}
                required
              />
            </label>
            <label>
              Category
              <input
                type="text"
                value={newProduct.category}
                onChange={(e) => setNewProduct({ ...newProduct, category: e.target.value })}
                required
              />
            </label>
            <div className="form-row-2">
              <label>
                Price (₹)
                <input
                  type="number"
                  step="0.01"
                  value={newProduct.price}
                  onChange={(e) => setNewProduct({ ...newProduct, price: e.target.value })}
                  required
                />
              </label>
              <label>
                Stock
                <input
                  type="number"
                  value={newProduct.stock}
                  onChange={(e) => setNewProduct({ ...newProduct, stock: e.target.value })}
                  required
                />
              </label>
            </div>
            <label>
              Product Image
              <select
                value={newProduct.image_url}
                onChange={(e) => setNewProduct({ ...newProduct, image_url: e.target.value })}
              >
                {PRODUCT_SVGS.map((path) => (
                  <option key={path} value={path}>{path.replace('/products/', '')}</option>
                ))}
              </select>
            </label>
            <label>
              Description
              <textarea
                rows={2}
                value={newProduct.description}
                onChange={(e) => setNewProduct({ ...newProduct, description: e.target.value })}
              />
            </label>
            <button type="submit">Add Product</button>
          </form>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Product</th>
                  <th>Category</th>
                  <th>Price</th>
                  <th>Stock</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {(products || []).map((p) => (
                  <tr key={p.id}>
                    <td>{p.id}</td>
                    <td>{p.name}</td>
                    <td>{p.category}</td>
                    <td>₹{p.price.toFixed(2)}</td>
                    <td>{p.stock}</td>
                    <td className="right">
                      <button type="button" className="btn-danger-outline" onClick={() => handleDeleteProduct(p.id)}>
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'orders' && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Order</th>
                <th>Customer</th>
                <th>Items</th>
                <th>Total</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {(ordersData?.orders || []).length === 0 ? (
                <tr><td colSpan={5} className="empty">No orders found.</td></tr>
              ) : (
                ordersData.orders.map((o) => (
                  <tr key={o.id}>
                    <td>#{o.id}</td>
                    <td>{o.username}</td>
                    <td>{o.items.map((it) => `${it.product_name} ×${it.quantity}`).join(', ')}</td>
                    <td>₹{o.total.toFixed(2)}</td>
                    <td>
                      <select
                        value={o.status}
                        onChange={(e) => handleOrderStatus(o.id, e.target.value)}
                      >
                        {['Placed', 'Processing', 'Shipped', 'Delivered', 'Cancelled'].map((s) => (
                          <option key={s} value={s}>{s}</option>
                        ))}
                      </select>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'users' && (
        <>
          <form className="admin-search-bar" onSubmit={handleUserSearch}>
            <input
              type="search"
              placeholder="Search registered users by username, email, or role…"
              value={userQuery}
              onChange={(e) => setUserQuery(e.target.value)}
            />
            <button type="submit">Search Users</button>
          </form>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Username</th>
                  <th>Role</th>
                  <th>Email</th>
                  <th>Joined</th>
                </tr>
              </thead>
              <tbody>
                {(usersData?.users || []).map((u) => (
                  <tr key={u.id}>
                    <td>{u.id}</td>
                    <td>{u.username}</td>
                    <td><span className="product-category">{u.role}</span></td>
                    <td>{u.email || '—'}</td>
                    <td>{u.created_at ? new Date(u.created_at * 1000).toLocaleDateString() : 'Seeded'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  )
}
