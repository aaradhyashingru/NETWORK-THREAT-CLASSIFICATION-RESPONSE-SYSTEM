import { useEffect, useState } from 'react'
import { Link, NavLink, useNavigate } from 'react-router-dom'
import { api } from '../api.js'
import { useFetch } from '../hooks/useFetch.js'

function formatMoney(n) {
  return new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' }).format(n || 0)
}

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
    window.addEventListener('vault-updated', bump)
    window.addEventListener('cart-updated', bump)
    return () => {
      window.removeEventListener('vault-updated', bump)
      window.removeEventListener('cart-updated', bump)
    }
  }, [])

  function handleSearch(e) {
    e.preventDefault()
    navigate(`/search?q=${encodeURIComponent(query)}`)
  }

  async function handleLogout() {
    try {
      await api.logout()
    } finally {
      window.dispatchEvent(new Event('vault-updated'))
      navigate('/')
    }
  }

  const online = !error

  return (
    <header className="navbar">
      <div className="navbar-inner">
        <Link to="/" className="brand">
          <span className="brand-mark">VB</span>
          <span>VaultBank</span>
        </Link>

        <form className="search-form" onSubmit={handleSearch}>
          <input
            type="search"
            placeholder="Search transactions, refs, merchants…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <button type="submit">Search</button>
        </form>

        <nav className="navbar-links">
          <span
            className={`status-dot ${online ? 'online' : 'offline'}`}
            title={online ? 'Core banking online' : 'Core banking degraded'}
          >
            {online ? 'Core Online' : 'Degraded'}
          </span>

          <NavLink to="/" end>Overview</NavLink>
          <NavLink to="/transfer">Transfer</NavLink>
          <NavLink to="/search">Ledger</NavLink>

          {session?.user ? (
            <>
              <span className="nav-user-pill tabular">
                {session.user} · {formatMoney(session.total_balance)}
              </span>
              <button className="link-button" onClick={handleLogout}>
                Sign out
              </button>
            </>
          ) : (
            <NavLink to="/login" className="btn-primary" style={{ padding: '7px 14px', color: '#03150e' }}>
              Sign in
            </NavLink>
          )}
        </nav>
      </div>
    </header>
  )
}
