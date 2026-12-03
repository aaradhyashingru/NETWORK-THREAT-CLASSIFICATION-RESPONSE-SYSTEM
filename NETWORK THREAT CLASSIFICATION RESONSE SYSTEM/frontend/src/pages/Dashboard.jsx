import { useState } from 'react'
import { api } from '../api.js'
import { usePolling } from '../hooks/usePolling.js'
import AlertsTable from '../components/AlertsTable.jsx'
import BlockedIpsTable from '../components/BlockedIpsTable.jsx'
import AttackChart from '../components/AttackChart.jsx'
import StatTiles from '../components/StatTiles.jsx'

const POLL_MS = 1500

export default function Dashboard() {
  const alerts = usePolling(() => api.alerts(100), POLL_MS)
  const blocks = usePolling(() => api.blocks(), POLL_MS)
  const summary = usePolling(() => api.summary(), POLL_MS)

  async function handleWireshark(ip) {
    try {
      await api.wireshark(ip)
    } catch (e) {
      console.error(e)
    }
  }

  async function handleUnblock(ip) {
    await api.unblock(ip)
  }

  async function handleUnblockAll() {
    await api.unblockAll()
  }

  return (
    <div className="dashboard">
      <h1>NetGuard Dashboard</h1>
      <p className="hint">Live view &mdash; updates automatically every {POLL_MS / 1000}s.</p>

      <StatTiles alerts={alerts} blocks={blocks} summary={summary} />

      <div className="dashboard-grid">
        <section>
          <h2>Attack counts (last 24h)</h2>
          <AttackChart counts={summary} />
        </section>

        <section>
          <div className="section-head-row">
            <h2>Currently blocked IPs</h2>
            <button disabled={!blocks || blocks.length === 0} onClick={handleUnblockAll}>
              Unblock All
            </button>
          </div>
          <BlockedIpsTable blocks={blocks} onUnblock={handleUnblock} onWireshark={handleWireshark} />
        </section>
      </div>

      <section>
        <h2>Recent alerts</h2>
        <AlertsTable alerts={alerts} />
      </section>
    </div>
  )
}
