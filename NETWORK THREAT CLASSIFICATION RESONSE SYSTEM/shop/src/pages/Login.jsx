import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api } from '../api.js'
import SpotlightCard from '../components/SpotlightCard.jsx'
import DecryptedText from '../components/DecryptedText.jsx'
import StarBorder from '../components/StarBorder.jsx'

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
      window.dispatchEvent(new Event('vault-updated'))
      navigate('/')
    } catch (err) {
      if (err.status === 401) {
        setError(err.data?.error || 'Invalid username or password.')
        setFailedAttempts(err.data?.failed_attempts ?? failedAttempts + 1)
      } else if (err.status === 403) {
        setError('Your IP has been blocked by NetGuard due to suspicious activity.')
      } else {
        setError('VaultBank core is temporarily unreachable. Please try again in a moment.')
      }
    } finally {
      setSubmitting(false)
    }
  }

  function fillDemo() {
    setUsername('admin')
    setPassword('admin123')
  }

  return (
    <div className="page-narrow">
      <SpotlightCard
        theme="dark"
        spotlightColor="#10b981"
        intensity={0.18}
        borderGlow={0.7}
        className="vault-card"
      >
        <div className="hero-eyebrow" style={{ marginBottom: '10px' }}>
          <DecryptedText text="VAULTBANK AUTHENTICATION GATEWAY" animateOn="view" speed={30} />
        </div>

        <h2 style={{ margin: '0 0 6px', fontSize: '1.45rem' }}>Sign in to your vault</h2>
        <p style={{ margin: '0 0 20px', color: 'var(--text-dim)', fontSize: '0.88rem' }}>
          Access checking balances, wire transfers, and audited transaction ledgers.
        </p>

        {failedAttempts > 0 && (
          <div className="alert alert-warning">
            <span>Failed attempts this session</span>
            <strong>{failedAttempts}</strong>
          </div>
        )}

        {error && <div className="alert alert-danger">{error}</div>}

        <form className="vault-form" onSubmit={handleSubmit}>
          <label>
            Username
            <input
              type="text"
              placeholder="e.g. admin"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="off"
            />
          </label>
          <label>
            Password
            <input
              type="password"
              placeholder="Enter vault passphrase"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="off"
            />
          </label>

          <div style={{ marginTop: '18px' }}>
            <StarBorder
              as="button"
              type="submit"
              disabled={submitting}
              theme="dark"
              color="#10b981"
              style={{ width: '100%' }}
            >
              {submitting ? 'Verifying credentials…' : 'Sign in securely'}
            </StarBorder>
          </div>
        </form>

        <div className="demo-box">
          <span>
            Demo account: <strong className="mono">admin</strong> / <strong className="mono">admin123</strong>
          </span>
          <button type="button" className="chip-btn" onClick={fillDemo}>
            Autofill
          </button>
        </div>
      </SpotlightCard>
    </div>
  )
}
