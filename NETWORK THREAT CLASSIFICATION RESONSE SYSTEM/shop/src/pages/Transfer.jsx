import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api.js'
import { useFetch } from '../hooks/useFetch.js'
import SpotlightCard from '../components/SpotlightCard.jsx'
import CountUp from '../components/CountUp.jsx'
import StarBorder from '../components/StarBorder.jsx'
import LoadingSpinner from '../components/LoadingSpinner.jsx'
import ServiceUnavailableBanner from '../components/ServiceUnavailableBanner.jsx'

function formatMoney(n) {
  return new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' }).format(n || 0)
}

export default function Transfer() {
  const { data: session } = useFetch((signal) => api.session(signal), [])
  const [refreshTick, setRefreshTick] = useState(0)
  const { data: acctData, loading, error } = useFetch(
    (signal) => api.accounts(signal),
    [refreshTick, session?.user]
  )
  const { data: txList } = useFetch(
    (signal) => api.transactions(6, signal),
    [refreshTick, session?.user]
  )

  const [fromId, setFromId] = useState('')
  const [recipient, setRecipient] = useState('')
  const [amount, setAmount] = useState('500')
  const [category, setCategory] = useState('Wire Transfer')
  const [note, setNote] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [formError, setFormError] = useState(null)
  const [receipt, setReceipt] = useState(null)

  const accounts = useMemo(() => acctData?.accounts || [], [acctData])

  useEffect(() => {
    if (accounts.length > 0 && !fromId) {
      setFromId(String(accounts[0].id))
    }
  }, [accounts, fromId])

  if (session && !session.user) {
    return (
      <div className="empty-state">
        <h2>Sign in required for fund transfers</h2>
        <p style={{ marginBottom: '18px' }}>
          Please authenticate with your VaultBank account to authorize domestic wires and internal transfers.
        </p>
        <Link to="/login" className="btn-primary">Sign in to VaultBank</Link>
      </div>
    )
  }

  async function handleTransfer(e) {
    e.preventDefault()
    setSubmitting(true)
    setFormError(null)
    setReceipt(null)
    try {
      const res = await api.transfer({
        from_account_id: fromId,
        recipient,
        amount,
        category,
        note,
      })
      setReceipt(res.transaction)
      setRecipient('')
      setNote('')
      setRefreshTick((n) => n + 1)
      window.dispatchEvent(new Event('vault-updated'))
    } catch (err) {
      if (err.status === 403) {
        setFormError('Your IP has been blocked by NetGuard due to suspicious activity.')
      } else {
        setFormError(err.data?.error || 'Transfer failed. Please check the details and try again.')
      }
    } finally {
      setSubmitting(false)
    }
  }

  const isNetworkErr = error && error.status !== 401

  return (
    <div className="page">
      <div className="section-header" style={{ marginTop: 0 }}>
        <div>
          <h1 style={{ margin: '0 0 4px', fontSize: '1.55rem' }}>Fund Transfer &amp; Wire Desk</h1>
          <p style={{ margin: 0, color: 'var(--text-dim)', fontSize: '0.9rem' }}>
            Send instant wires or vendor payouts. All transfer metadata is audited by NetGuard AI.
          </p>
        </div>
      </div>

      {isNetworkErr && <ServiceUnavailableBanner />}
      {!isNetworkErr && loading && !acctData && <LoadingSpinner label="Loading accounts…" />}

      {accounts.length > 0 && (
        <div className="split-grid">
          <SpotlightCard
            theme="dark"
            spotlightColor="#10b981"
            intensity={0.16}
            borderGlow={0.65}
            className="vault-card"
          >
            <h2 style={{ margin: '0 0 16px', fontSize: '1.1rem' }}>Initiate Transfer</h2>

            {formError && <div className="alert alert-danger">{formError}</div>}
            {receipt && (
              <div className="alert alert-success">
                <span>
                  Transfer completed: <strong className="mono">{receipt.tx_ref}</strong> to{' '}
                  <strong>{receipt.merchant_or_party}</strong>
                </span>
                <strong className="tabular">{formatMoney(receipt.amount)}</strong>
              </div>
            )}

            <form className="vault-form" onSubmit={handleTransfer}>
              <label>
                Source Account
                <select value={fromId} onChange={(e) => setFromId(e.target.value)}>
                  {accounts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.account_name} ({a.account_number}) — {formatMoney(a.balance)}
                    </option>
                  ))}
                </select>
              </label>

              <label>
                Recipient Name or Account / IBAN
                <input
                  type="text"
                  placeholder="e.g. Meridian Cloud Partners or VB-9012-4410"
                  value={recipient}
                  onChange={(e) => setRecipient(e.target.value)}
                />
              </label>

              <label>
                Category
                <select value={category} onChange={(e) => setCategory(e.target.value)}>
                  <option value="Wire Transfer">Wire Transfer</option>
                  <option value="Vendor Payment">Vendor Payment</option>
                  <option value="Payroll">Payroll</option>
                  <option value="FX Settlement">FX Settlement</option>
                  <option value="Internal Transfer">Internal Transfer</option>
                </select>
              </label>

              <label>
                Amount (USD)
                <input
                  type="number"
                  min="0.01"
                  step="0.01"
                  value={amount}
                  onChange={(e) => setAmount(e.target.value)}
                />
              </label>

              <div className="preset-row">
                {['250', '1000', '5000', '10000'].map((val) => (
                  <button
                    key={val}
                    type="button"
                    className={`chip-btn ${amount === val ? 'active' : ''}`}
                    onClick={() => setAmount(val)}
                  >
                    ${Number(val).toLocaleString()}
                  </button>
                ))}
              </div>

              <label>
                Payment Memo / Reference Note
                <input
                  type="text"
                  placeholder="Invoice # or settlement memo"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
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
                  {submitting ? 'Authorizing wire…' : 'Authorize & Send Funds'}
                </StarBorder>
              </div>
            </form>
          </SpotlightCard>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
            <SpotlightCard
              theme="dark"
              spotlightColor="#38bdf8"
              intensity={0.14}
              borderGlow={0.55}
              className="vault-card"
            >
              <div style={{ color: 'var(--text-dim)', fontSize: '0.8rem', fontWeight: 600 }}>
                TOTAL AVAILABLE LIQUIDITY
              </div>
              <div className="account-balance tabular" style={{ margin: '6px 0 14px', fontSize: '2rem' }}>
                <CountUp
                  to={acctData?.total_balance || 0}
                  decimals={2}
                  separator=","
                  prefix="$"
                  duration={0.8}
                  trigger="load"
                />
              </div>

              {accounts.map((a) => (
                <div
                  key={a.id}
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    padding: '10px 0',
                    borderTop: '1px solid var(--border)',
                    fontSize: '0.86rem',
                  }}
                >
                  <div>
                    <div style={{ fontWeight: 600 }}>{a.account_name}</div>
                    <div className="mono" style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                      {a.account_number}
                    </div>
                  </div>
                  <div className="tabular" style={{ fontWeight: 700 }}>{formatMoney(a.balance)}</div>
                </div>
              ))}
            </SpotlightCard>

            {txList && txList.length > 0 && (
              <div className="table-panel" style={{ padding: '18px' }}>
                <div style={{ fontWeight: 700, fontSize: '0.94rem', marginBottom: '10px' }}>
                  Latest Activity
                </div>
                {txList.slice(0, 4).map((t) => (
                  <div
                    key={t.id}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      padding: '8px 0',
                      borderTop: '1px solid var(--border)',
                      fontSize: '0.83rem',
                    }}
                  >
                    <div>
                      <div style={{ fontWeight: 600 }}>{t.merchant_or_party}</div>
                      <div className="mono" style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                        {t.tx_ref} · {t.created_at}
                      </div>
                    </div>
                    <div className={`tabular ${t.tx_type === 'credit' ? 'amount-credit' : 'amount-debit'}`}>
                      {t.tx_type === 'credit' ? '+' : '-'}{formatMoney(t.amount)}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
