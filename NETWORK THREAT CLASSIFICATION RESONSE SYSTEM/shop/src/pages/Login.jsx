import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api } from '../api.js'

export default function Login() {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState(null)
  const [failedAttempts, setFailedAttempts] = useState(0)
  const [submitting, setSubmitting] = useState(false)
  const navigate = useNavigate()

  async function handleSubmit(e) {
    e.preventDefault()
    setSubmitting(true)
    setError(null)
    try {
      await api.login(username, password)
      window.dispatchEvent(new Event('cart-updated'))
      window.dispatchEvent(new Event('wishlist-updated'))
      navigate('/')
    } catch (err) {
      if (err.status === 401) {
        setError(err.data?.error || 'Invalid username or password.')
        setFailedAttempts(err.data?.failed_attempts ?? failedAttempts + 1)
      } else if (err.status === 403) {
        setError('Your IP has been blocked by NetGuard due to suspicious activity.')
      } else {
        setError('ShopNest is temporarily unreachable. Please try again in a moment.')
      }
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="page page-narrow">
      <div className="auth-card">
        <h2>Login</h2>
        <p className="auth-sub">Sign in to manage your wishlist, orders, and reviews.</p>

        {failedAttempts > 0 && (
          <div className="alert alert-warning">
            <span>Failed attempts this session</span>
            <strong>{failedAttempts}</strong>
          </div>
        )}

        {error && <div className="alert alert-danger">{error}</div>}

        <form onSubmit={handleSubmit}>
          <label>
            Username
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="off"
            />
          </label>
          <label>
            Password
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="off"
            />
          </label>
          <button type="submit" disabled={submitting}>
            {submitting ? 'Logging in…' : 'Log in'}
          </button>
        </form>

        <div className="auth-footer">
          <span>New to ShopNest? <Link to="/register">Create an account</Link></span>
          <span>Store staff? <Link to="/admin">Admin Login</Link></span>
        </div>
      </div>
    </div>
  )
}
