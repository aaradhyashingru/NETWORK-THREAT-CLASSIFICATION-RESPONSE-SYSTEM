import { Link } from 'react-router-dom'
import { api } from '../api.js'
import { useFetch } from '../hooks/useFetch.js'
import BlurText from '../components/BlurText.jsx'
import CountUp from '../components/CountUp.jsx'
import DecryptedText from '../components/DecryptedText.jsx'
import SpotlightCard from '../components/SpotlightCard.jsx'
import StarBorder from '../components/StarBorder.jsx'
import VirtualCard from '../components/VirtualCard.jsx'
import LoadingSpinner from '../components/LoadingSpinner.jsx'
import ServiceUnavailableBanner from '../components/ServiceUnavailableBanner.jsx'

function formatMoney(n) {
  return new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' }).format(n || 0)
}

export default function Home() {
  const { data: overview, loading, error } = useFetch((signal) => api.overview(signal), [], { pollMs: 4000 })

  const authenticated = Boolean(overview?.authenticated)
  const accounts = overview?.accounts || []
  const recentTx = overview?.recent_transactions || []
  const services = overview?.services || []

  return (
    <div className="page">
      {error && <ServiceUnavailableBanner />}
      {!error && loading && !overview && <LoadingSpinner label="Connecting to VaultBank Core…" />}

      {!error && overview && !authenticated && (
        <>
          <section className="hero-banner">
            <div style={{ flex: '1 1 420px' }}>
              <div className="hero-eyebrow">
                <DecryptedText
                  text="TLS 1.3 ENCRYPTED · NETGUARD IDS PROTECTED"
                  animateOn="view"
                  speed={30}
                />
              </div>

              <BlurText
                text="Institutional-Grade Digital Private Banking"
                className="hero-title"
                trigger="load"
                delay={55}
                stepDuration={0.32}
              />

              <p className="hero-sub">
                Real-time treasury accounts, instant domestic &amp; global wire transfers, and
                searchable transaction ledgers—monitored continuously by NetGuard AI.
              </p>

              <div className="hero-actions">
                <Link to="/login">
                  <StarBorder theme="dark" color="#10b981">
                    Sign In to Vault
                  </StarBorder>
                </Link>
                <Link to="/search" className="btn-secondary">
                  Explore Services &amp; Search
                </Link>
              </div>
            </div>

            <VirtualCard holder="VAULTBANK PRIVATE" last4="4419" />
          </section>

          <div className="section-header">
            <h2 className="section-title">Core Banking Capabilities</h2>
          </div>

          <div className="accounts-grid">
            {services.map((svc) => (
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
                  <span>Status: Operational</span>
                  <Link to="/login">Open Vault →</Link>
                </div>
              </SpotlightCard>
            ))}
          </div>
        </>
      )}

      {!error && overview && authenticated && (
        <>
          <section className="hero-banner">
            <div style={{ flex: '1 1 420px' }}>
              <div className="hero-eyebrow">
                <DecryptedText
                  text={`AUTHENTICATED SESSION · ${overview.user.toUpperCase()}`}
                  animateOn="view"
                  speed={30}
                />
              </div>

              <BlurText
                text={`Total Liquidity Overview`}
                className="hero-title"
                trigger="load"
                delay={50}
                stepDuration={0.28}
              />

              <div className="balance-hero-figure tabular">
                <CountUp
                  to={overview.total_balance || 0}
                  decimals={2}
                  separator=","
                  prefix="$"
                  duration={1.1}
                  trigger="load"
                />
              </div>

              <p className="hero-sub">
                Combined available balance across {accounts.length} VaultBank accounts.
              </p>

              <div className="hero-actions">
                <Link to="/transfer">
                  <StarBorder theme="dark" color="#10b981">
                    Send Wire / Transfer
                  </StarBorder>
                </Link>
                <Link to="/search" className="btn-secondary">
                  Search Transaction Ledger
                </Link>
              </div>
            </div>

            <VirtualCard
              holder={overview.user}
              last4={accounts[0]?.card_last4 || '4419'}
              balanceLabel={accounts[0] ? formatMoney(accounts[0].balance) : undefined}
            />
          </section>

          <div className="section-header">
            <h2 className="section-title">Accounts &amp; Treasury Vaults</h2>
            <Link to="/transfer" style={{ fontSize: '0.86rem', fontWeight: 600 }}>
              Move funds →
            </Link>
          </div>

          <div className="accounts-grid">
            {accounts.map((acc) => (
              <SpotlightCard
                key={acc.id}
                theme="dark"
                spotlightColor="#10b981"
                intensity={0.18}
                borderGlow={0.65}
                className="account-card"
              >
                <div>
                  <span className="account-type-pill">{acc.account_type}</span>
                  <h3 className="account-name">{acc.account_name}</h3>
                  <div className="account-num mono">{acc.account_number}</div>
                </div>

                <div className="account-balance tabular">
                  <CountUp
                    to={acc.balance}
                    decimals={2}
                    separator=","
                    prefix="$"
                    duration={1.0}
                    trigger="load"
                  />
                </div>

                <div className="account-meta">
                  <span>APY: {acc.apy.toFixed(2)}%</span>
                  <span>Routing: {acc.routing_number}</span>
                </div>
              </SpotlightCard>
            ))}
          </div>

          <div className="section-header">
            <h2 className="section-title">Recent Ledger Activity</h2>
            <Link to="/search" style={{ fontSize: '0.86rem', fontWeight: 600 }}>
              View &amp; search all →
            </Link>
          </div>

          <div className="table-panel">
            <div className="table-scroll">
              <table className="ledger-table">
                <thead>
                  <tr>
                    <th>Reference</th>
                    <th>Counterparty</th>
                    <th>Category</th>
                    <th>Account</th>
                    <th>Date</th>
                    <th>Status</th>
                    <th style={{ textAlign: 'right' }}>Amount</th>
                  </tr>
                </thead>
                <tbody>
                  {recentTx.map((tx) => (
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
        </>
      )}
    </div>
  )
}
