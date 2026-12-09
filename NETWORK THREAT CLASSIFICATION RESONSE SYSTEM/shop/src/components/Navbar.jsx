import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api } from '../api.js'
import { useFetch } from '../hooks/useFetch.js'

export default function Navbar() {
  const [query, setQuery] = useState('')
  const [refreshTick, setRefreshTick] = useState(0)
  const navigate = useNavigate()

  const { data: session, error } = useFetch(
    (signal) => api.session(signal),
    [refreshTick],
    { pollMs: 2000 }
  )

  useEffect(() => {
    const bump = () => setRefreshTick((n) => n + 1)
    window.addEventListener('cart-updated', bump)
    return () => window.removeEventListener('cart-updated', bump)
  }, [])

  function handleSearch(e) {
    e.preventDefault()
    navigate(`/search?q=${encodeURIComponent(query)}`)
  }

  async function handleLogout() {
    try {
      await api.logout()
    } finally {
      setRefreshTick((n) => n + 1)
      navigate('/')
    }
  }

  const online = !error

  return (
    <header className="navbar">
      <div className="navbar-inner">
        <Link to="/" className="brand">
          🛍️ ShopNest
        </Link>

        <form className="search-form" onSubmit={handleSearch}>
          <input
            type="search"
            placeholder="Search products…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <button type="submit">Search</button>
        </form>

        <nav className="navbar-links">
          <span className={`status-dot ${online ? 'online' : 'offline'}`} title={online ? 'Online' : 'Degraded'}>
            {online ? '🟢 Online' : '🔴 Degraded'}
          </span>
          <Link to="/cart">
            🛒 Cart{session?.cart_count ? <span className="badge">{session.cart_count}</span> : null}
          </Link>
          {session?.user ? (
            <>
              <span>Welcome, {session.user}</span>
              <button className="link-button" onClick={handleLogout}>
                Logout
              </button>
            </>
          ) : (
            <Link to="/login">Login</Link>
          )}
        </nav>
      </div>
    </header>
  )
}
