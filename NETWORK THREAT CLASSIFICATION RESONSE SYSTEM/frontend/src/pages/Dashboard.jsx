import { useEffect, useState } from 'react'
import { io } from 'socket.io-client'
import { api } from '../api.js'
import { usePolling } from '../hooks/usePolling.js'
import AlertsTable from '../components/AlertsTable.jsx'
import BlockedIpsTable from '../components/BlockedIpsTable.jsx'
import AttackChart from '../components/AttackChart.jsx'
import ModelInfo from '../components/ModelInfo.jsx'
import StatTiles from '../components/StatTiles.jsx'

const POLL_MS = 1500

export default function Dashboard() {
  const polledAlerts = usePolling(() => api.alerts(100), POLL_MS)
  const blocks = usePolling(() => api.blocks(), POLL_MS)
  const summary = usePolling(() => api.summary(), POLL_MS)
  const [liveAlerts, setLiveAlerts] = useState([])
  const [actionMsg, setActionMsg] = useState(null)

  useEffect(() => {
    const socket = io({ transports: ['websocket', 'polling'] })
    socket.on('new_alert', (alert) => {
      setLiveAlerts((prev) => {
        if (prev.some((a) => a.id === alert.id)) return prev
        return [alert, ...prev].slice(0, 100)
      })
    })
    return () => socket.disconnect()
  }, [])

  const alerts = (() => {
    const map = new Map()
    for (const a of polledAlerts || []) map.set(a.id, a)
    for (const a of liveAlerts) map.set(a.id, a)
    return Array.from(map.values()).sort((a, b) => b.ts - a.ts).slice(0, 100)
  })()

  async function handleWireshark(ip) {
    setActionMsg(null)
    try {
      await api.wireshark(ip)
    } catch (e) {
      setActionMsg({ type: 'error', text: e.message || 'Failed to launch Wireshark.' })
    }
  }

  async function handleUnblock(ip) {
    setActionMsg(null)
    try {
      await api.unblock(ip)
    } catch (e) {
      setActionMsg({ type: 'error', text: e.message || `Failed to unblock ${ip}.` })
    }
  }

  async function handleUnblockAll() {
    setActionMsg(null)
    try {
      await api.unblockAll()
    } catch (e) {
      setActionMsg({ type: 'error', text: e.message || 'Failed to unblock IPs.' })
    }
  }

  async function handleGenerateReport() {
    setActionMsg(null)
    try {
      const res = await fetch('/api/reports/generate', { method: 'POST' })
      const data = await res.json()
      if (!res.ok) throw new Error(data.error || 'Report generation failed')
      setActionMsg({ type: 'ok', text: `Report saved: ${data.path}` })
    } catch (e) {
      setActionMsg({ type: 'error', text: e.message || 'Failed to generate report.' })
    }
  }

  return (
    <div className="dashboard">
      <div className="section-head-row">
        <div>
          <h1>NetGuard Dashboard</h1>
          <p className="hint">Live view &mdash; real-time WebSocket stream + {POLL_MS / 1000}s sync.</p>
        </div>
        <button type="button" onClick={handleGenerateReport}>
          Export Threat Report
        </button>
      </div>

      {actionMsg && (
        <div className={`action-banner ${actionMsg.type === 'error' ? 'action-error' : 'action-ok'}`}>
          <span>{actionMsg.text}</span>
          <button type="button" onClick={() => setActionMsg(null)}>✕</button>
        </div>
      )}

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

      <section>
        <h2>Trained ML Models &amp; Evaluation Metrics</h2>
        <ModelInfo />
      </section>
    </div>
  )
}
