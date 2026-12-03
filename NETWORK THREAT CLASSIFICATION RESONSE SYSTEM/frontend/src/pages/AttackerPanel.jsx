import { useEffect, useRef, useState } from 'react'
import { api } from '../api.js'
import { usePolling } from '../hooks/usePolling.js'
import AttackVisualization from '../components/AttackVisualization.jsx'
import AlertsTable from '../components/AlertsTable.jsx'
import BlockedIpsTable from '../components/BlockedIpsTable.jsx'

const POLL_MS = 800

const STATUS_LABEL = {
  idle: null,
  running: '🔍 Monitoring... attack in progress',
  detected: '🎯 THREAT DETECTED',
  blocked: '🚫 IP BLOCKED — attack mitigated',
}

const ATTACK_META = {
  ddos: { icon: '🌊', desc: 'Floods the storefront with requests until it struggles to keep up.' },
  brute_force: { icon: '🔑', desc: 'Repeatedly guesses login credentials against the auth endpoint.' },
  syn_flood: { icon: '⚡', desc: 'Opens connections and abandons every one before they complete.' },
  icmp_flood: { icon: '📡', desc: 'Sends a burst of ping requests. Runs as this machine, not spoofed.' },
  port_scan: { icon: '🔎', desc: 'Probes many ports in sequence, looking for anything open.' },
  sql_injection: { icon: '💉', desc: 'Submits database-manipulation payloads via search and login.' },
}

export default function AttackerPanel() {
  const [attackConfig, setAttackConfig] = useState(null)
  const [activeKind, setActiveKind] = useState(null) 
  const [status, setStatus] = useState('idle')
  const [attemptCount, setAttemptCount] = useState(0)
  const sessionStartRef = useRef(null)
  const alertedRef = useRef(new Set())
  const [popup, setPopup] = useState(null)

  const [severities, setSeverities] = useState({
    ddos: 'HIGH',
    brute_force: 'HIGH',
    syn_flood: 'HIGH',
    // icmp_flood.py can't spoof its source on Windows (see its own
    // comments) -- it always appears as this machine's real IP, so a
    // High/Block severity here blocks the operator, not an "attacker".
    // Defaulting to Medium here (instead of relying on remembering to
    // change it every session) is what actually prevents the self-lockout.
    icmp_flood: 'MEDIUM',
    port_scan: 'HIGH',
    sql_injection: 'MEDIUM'
  })

  const recentAlerts = usePolling(() => api.alerts(20), POLL_MS)
  const attackStatus = usePolling(() => api.attackStatus(), POLL_MS)
  const blocks = usePolling(() => api.blocks(), POLL_MS)

  async function handleUnblock(ip) {
    await api.unblock(ip)
  }

  async function handleUnblockAll() {
    await api.unblockAll()
  }

  async function handleWireshark(ip) {
    try {
      await api.wireshark(ip)
    } catch (e) {
      console.error(e)
    }
  }

  useEffect(() => {
    api.attackConfig().then(setAttackConfig).catch(() => {})
  }, [])

  useEffect(() => {
    if (!activeKind || !recentAlerts || !sessionStartRef.current) return
    const relevant = recentAlerts.filter(
      (a) => (a.attack_type.toLowerCase() === activeKind.toLowerCase() || 
              (a.attack_type === 'brute_force' && activeKind === 'brute_force') ||
              (a.attack_type === 'SYN_FLOOD' && activeKind === 'syn_flood') ||
              (a.attack_type === 'ICMP_FLOOD' && activeKind === 'icmp_flood') ||
              (a.attack_type === 'PORT_SCAN' && activeKind === 'port_scan') ||
              (a.attack_type === 'DDOS' && activeKind === 'ddos') ||
              (a.attack_type === 'SQL_INJECTION' && activeKind === 'sql_injection')) &&
             a.ts >= sessionStartRef.current
    )
    if (relevant.length > 0) {
      setStatus(relevant.some((a) => a.blocked) ? 'blocked' : 'detected')

      // Handle medium severity popup/sound
      relevant.forEach(a => {
        if (a.severity === 'MEDIUM' && !alertedRef.current.has(a.id)) {
           alertedRef.current.add(a.id)
           
           // Play beep sound
           try {
             const ctx = new (window.AudioContext || window.webkitAudioContext)()
             const osc = ctx.createOscillator()
             osc.type = 'sine'
             osc.frequency.setValueAtTime(440, ctx.currentTime)
             osc.connect(ctx.destination)
             osc.start()
             osc.stop(ctx.currentTime + 0.3)
           } catch (e) {
             console.error("Audio error", e)
           }

           // Show popup
           setPopup({ title: 'Medium Severity Alert', msg: `${a.attack_type} detected from ${a.src_ip}` })
           setTimeout(() => setPopup(null), 4000)
        }
      })
    }
  }, [recentAlerts, activeKind])

  useEffect(() => {
    if (activeKind !== 'brute_force' || status !== 'running') return
    const total = attackConfig?.brute_force?.attempts ?? 15
    let n = 0
    const id = setInterval(() => {
      n += 1
      setAttemptCount(n)
      if (n >= total) clearInterval(id)
    }, 220)
    return () => clearInterval(id)
  }, [activeKind, status, attackConfig])

  async function launch(kind) {
    setActiveKind(kind)
    setStatus('running')
    setAttemptCount(0)
    sessionStartRef.current = Date.now() / 1000
    try {
      if (kind === 'ddos') await api.launchDdos(severities[kind])
      else if (kind === 'brute_force') await api.launchBruteForce(severities[kind])
      else if (kind === 'syn_flood') await api.launchSynFlood(severities[kind])
      else if (kind === 'icmp_flood') await api.launchIcmpFlood(severities[kind])
      else if (kind === 'port_scan') await api.launchPortScan(severities[kind])
      else if (kind === 'sql_injection') await api.launchSqlInjection(severities[kind])
    } catch (e) {
      console.error(e)
    }
  }

  const ddosRunningOnBackend = attackStatus?.ddos?.running ?? false
  const bruteRunningOnBackend = attackStatus?.brute_force?.running ?? false
  const synFloodRunningOnBackend = attackStatus?.syn_flood?.running ?? false
  const icmpFloodRunningOnBackend = attackStatus?.icmp_flood?.running ?? false
  const portScanRunningOnBackend = attackStatus?.port_scan?.running ?? false
  const sqlInjectionRunningOnBackend = attackStatus?.sql_injection?.running ?? false

  const isRunning = (kind) => {
      if (kind === 'ddos') return ddosRunningOnBackend
      if (kind === 'brute_force') return bruteRunningOnBackend
      if (kind === 'syn_flood') return synFloodRunningOnBackend
      if (kind === 'icmp_flood') return icmpFloodRunningOnBackend
      if (kind === 'port_scan') return portScanRunningOnBackend
      if (kind === 'sql_injection') return sqlInjectionRunningOnBackend
      return false
  }

  const vizActive = activeKind && (isRunning(activeKind) || status === 'running')
  const updateSeverity = (kind, sev) => setSeverities(s => ({...s, [kind]: sev}))

  const renderAttackBtn = (kind, label) => {
    const meta = ATTACK_META[kind] || {}
    const running = isRunning(kind)
    return (
      <div className={`attack-card attack-card-${kind}${running ? ' is-running' : ''}`}>
        <div className="attack-card-header">
          <div className="attack-card-icon">{meta.icon}</div>
          <div>
            <div className="attack-card-title">{label}</div>
            <div className="attack-card-desc">{meta.desc}</div>
          </div>
        </div>

        <div className="severity-select-wrapper">
          <select
            value={severities[kind]}
            onChange={e => updateSeverity(kind, e.target.value)}
            disabled={running}
          >
            <option value="LOW">Low · Log only</option>
            <option value="MEDIUM">Medium · Popup</option>
            <option value="HIGH">High · Block</option>
          </select>
        </div>

        <button disabled={running} onClick={() => launch(kind)}>
          {running ? 'Running…' : 'Launch attack'}
        </button>
      </div>
    )
  }

  return (
    <div className="panel">
      <h1>Attacker Control Panel</h1>
      <p className="hint">
        These buttons launch a REAL attack against your local ShopNest site (127.0.0.1 only).
      </p>

      {popup && (
        <div className="popup-toast">
          <h3>{popup.title}</h3>
          <p>{popup.msg}</p>
        </div>
      )}

      <section>
        <div className="attack-buttons">
          {renderAttackBtn('ddos', 'DDoS Attack')}
          {renderAttackBtn('brute_force', 'Brute Force')}
          {renderAttackBtn('syn_flood', 'SYN Flood')}
          {renderAttackBtn('icmp_flood', 'ICMP Flood')}
          {renderAttackBtn('port_scan', 'Port Scan')}
          {renderAttackBtn('sql_injection', 'SQL Injection')}
        </div>

        {activeKind && (
          <div className="viz-panel">
            <AttackVisualization
              kind={activeKind === 'brute_force' ? 'brute_force' : 'ddos'}
              active={vizActive}
              attemptCount={activeKind === 'brute_force' ? attemptCount : undefined}
              attemptTotal={attackConfig?.brute_force?.attempts}
            />
            {STATUS_LABEL[status] && (
              <div className={"status-badge status-" + status}>{STATUS_LABEL[status]}</div>
            )}
          </div>
        )}
      </section>

      <div className="section-head-row">
        <h2>Currently blocked IPs</h2>
        <button disabled={!blocks || blocks.length === 0} onClick={handleUnblockAll}>
          Unblock All
        </button>
      </div>
      <section>
        <BlockedIpsTable blocks={blocks} onUnblock={handleUnblock} onWireshark={handleWireshark} />
      </section>

      <h2>Live Detection Feed</h2>
      <section>
        <AlertsTable alerts={recentAlerts} />
      </section>
    </div>
  )
}

