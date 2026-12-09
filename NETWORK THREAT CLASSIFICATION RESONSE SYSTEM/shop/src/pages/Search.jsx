import { useEffect, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { api } from '../api.js'
import { useFetch } from '../hooks/useFetch.js'
import SpotlightCard from '../components/SpotlightCard.jsx'
import LoadingSpinner from '../components/LoadingSpinner.jsx'
import ServiceUnavailableBanner from '../components/ServiceUnavailableBanner.jsx'

function formatMoney(n) {
  return new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' }).format(n || 0)
}

const QUICK_FILTERS = ['', 'Completed', 'Pending', 'Cloud Infra', 'Wire Transfer', 'Payroll']

export default function Search() {
  const [params] = useSearchParams()
  const navigate = useNavigate()
  const q = params.get('q') || ''
  const [input, setInput] = useState(q)

  useEffect(() => {
    setInput(q)
  }, [q])

  const { data: session } = useFetch((signal) => api.session(signal), [])
  const isAuthed = Boolean(session?.user)

  const { data: rows, loading, error } = useFetch(
    (signal) => (isAuthed ? api.searchTransactions(q, signal) : api.searchProducts(q, signal)),
    [q, isAuthed]
  )

  function handleSubmit(e) {
    e.preventDefault()
    navigate(`/search?q=${encodeURIComponent(input)}`)
  }

  return (
    <div className="page">
      <div className="section-header" style={{ marginTop: 0, flexWrap: 'wrap', gap: '14px' }}>
        <div>
          <h1 style={{ margin: '0 0 4px', fontSize: '1.55rem' }}>
            {isAuthed ? 'Transaction Ledger & Search' : 'VaultBank Directory Search'}
          </h1>
          <p style={{ margin: 0, color: 'var(--text-dim)', fontSize: '0.9rem' }}>
            {isAuthed
              ? 'Search by reference ID, counterparty, category, account number, or memo.'
              : 'Sign in to search private transactions, or search public banking services below.'}
          </p>
        </div>

        {!isAuthed && (
          <Link to="/login" className="btn-primary">Sign in for Full Ledger</Link>
        )}
      </div>

      <SpotlightCard
        theme="dark"
        spotlightColor="#10b981"
        intensity={0.14}
        borderGlow={0.5}
        className="vault-card"
        style={{ padding: '18px 20px', marginBottom: '20px' }}
      >
        <form onSubmit={handleSubmit} style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
          <input
            type="search"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder={
              isAuthed
                ? 'Search transactions (e.g. Stripe, AWS, TXN-ADM-9041, Pending)…'
                : 'Search VaultBank products & services…'
            }
            style={{
              flex: '1 1 280px',
              padding: '10px 14px',
              background: 'rgba(7, 11, 20, 0.85)',
              color: 'var(--text)',
              border: '1px solid var(--border-strong)',
              borderRadius: '9px',
              fontSize: '0.92rem',
              outline: 'none',
            }}
          />
          <button type="submit" className="btn-primary">Search</button>
          {q && (
            <button
              type="button"
              className="btn-secondary"
              onClick={() => navigate('/search')}
            >
              Clear
            </button>
          )}
        </form>

        {isAuthed && (
          <div className="preset-row" style={{ marginTop: '12px', marginBottom: 0, flexWrap: 'wrap' }}>
            {QUICK_FILTERS.map((tag) => (
              <button
                key={tag || 'all'}
                type="button"
                className={`chip-btn ${q === tag ? 'active' : ''}`}
                onClick={() => navigate(tag ? `/search?q=${encodeURIComponent(tag)}` : '/search')}
              >
                {tag || 'All Transactions'}
              </button>
            ))}
          </div>
        )}
      </SpotlightCard>

      {error && <ServiceUnavailableBanner />}
      {!error && loading && <LoadingSpinner label="Querying ledger…" />}

      {!error && !loading && rows && rows.length === 0 && (
        <div className="empty-state">
          No matching records found for <strong className="mono">{q}</strong>.
        </div>
      )}

      {!error && !loading && rows && rows.length > 0 && isAuthed && (
        <div className="table-panel">
          <div className="table-scroll">
            <table className="ledger-table">
              <thead>
                <tr>
                  <th>Reference</th>
                  <th>Counterparty &amp; Memo</th>
                  <th>Category</th>
                  <th>Account</th>
                  <th>Date</th>
                  <th>Status</th>
                  <th style={{ textAlign: 'right' }}>Amount</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((tx) => (
                  <tr key={tx.id}>
                    <td className="mono" style={{ fontSize: '0.8rem', color: 'var(--text-dim)' }}>{tx.tx_ref}</td>
                    <td>
                      <div style={{ fontWeight: 600 }}>{tx.merchant_or_party}</div>
                      <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>{tx.note}</div>
                    </td>
                    <td><span className="pill pill-cat">{tx.category}</span></td>
                    <td className="mono" style={{ fontSize: '0.8rem', color: 'var(--text-dim)' }}>{tx.account_number}</td>
                    <td className="tabular" style={{ color: 'var(--text-dim)', fontSize: '0.82rem' }}>{tx.created_at}</td>
                    <td>
                      <span className={`pill ${tx.status === 'Pending' ? 'pill-pending' : 'pill-completed'}`}>
                        {tx.status}
                      </span>
                    </td>
                    <td
                      className={`tabular ${tx.tx_type === 'credit' ? 'amount-credit' : 'amount-debit'}`}
                      style={{ textAlign: 'right' }}
                    >
                      {tx.tx_type === 'credit' ? '+' : '-'}{formatMoney(tx.amount)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {!error && !loading && rows && rows.length > 0 && !isAuthed && (
        <div className="accounts-grid">
          {rows.map((svc) => (
            <SpotlightCard
              key={svc.id}
              theme="dark"
              spotlightColor="#10b981"
              intensity={0.16}
              borderGlow={0.6}
              className="account-card"
            >
              <div>
                <span className="account-type-pill">{svc.category}</span>
                <h3 className="account-name">{svc.name}</h3>
                <p style={{ color: 'var(--text-dim)', fontSize: '0.86rem', lineHeight: 1.5, margin: '8px 0 0' }}>
                  {svc.description}
                </p>
              </div>
              <div className="account-meta">
                <span>VaultBank Service</span>
                <Link to="/login">Sign in →</Link>
              </div>
            </SpotlightCard>
          ))}
        </div>
      )}
    </div>
  )
}
