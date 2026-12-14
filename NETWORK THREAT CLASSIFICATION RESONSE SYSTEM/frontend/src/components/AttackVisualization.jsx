import { useMemo } from 'react'
import './AttackVisualization.css'

const BOT_COUNT = 14
const RADIUS = 140

const LINK_META = {
  brute_force: { icon: '🔑', actor: 'Attacker', label: 'Credential Spray' },
  syn_flood: { icon: '⚡', actor: 'SYN Bots', label: 'Half-Open SYN Burst' },
  icmp_flood: { icon: '📡', actor: 'Ping Flood', label: 'ICMP Echo Burst' },
  port_scan: { icon: '🔎', actor: 'Scanner', label: 'Probing Ports 1–300' },
  sql_injection: { icon: '💉', actor: 'Injector', label: 'SQLi Payload Probe' },
}

function polarToXY(angleDeg, radius) {
  const rad = (angleDeg * Math.PI) / 180
  return { x: Math.cos(rad) * radius, y: Math.sin(rad) * radius }
}

export default function AttackVisualization({ kind, active, attemptCount, attemptTotal }) {
  const bots = useMemo(
    () =>
      Array.from({ length: BOT_COUNT }, (_, i) => {
        const angle = (360 / BOT_COUNT) * i
        const { x, y } = polarToXY(angle, RADIUS)
        return { id: i, x, y, delay: (i % 7) * 0.13 }
      }),
    []
  )

  if (kind !== 'ddos') {
    const meta = LINK_META[kind] || LINK_META.brute_force
    return (
      <div className={`viz viz-brute ${active ? 'active' : ''}`}>
        <div className="viz-attacker">
          🧑‍💻
          <span>{meta.actor}</span>
        </div>
        <div className="viz-brute-link">
          <div className="viz-key">{meta.icon}</div>
          <span className="viz-link-caption">{meta.label}</span>
        </div>
        <div className="viz-server">
          🖥️
          <span>ShopNest</span>
        </div>
        {kind === 'brute_force' && typeof attemptCount === 'number' && (
          <div className="viz-attempt-counter">
            attempt {attemptCount}
            {attemptTotal ? ` / ${attemptTotal}` : ''}
          </div>
        )}
      </div>
    )
  }

  return (
    <div className={`viz viz-ddos ${active ? 'active' : ''}`}>
      <div className="viz-server">
        🖥️
        <span>ShopNest Server</span>
      </div>
      {bots.map((b) => (
        <div key={b.id} className="viz-bot" style={{ transform: `translate(${b.x}px, ${b.y}px)` }}>
          <div className="viz-bot-icon">🤖</div>
          <div
            className="viz-packet"
            style={{ '--dx': `${-b.x}px`, '--dy': `${-b.y}px`, animationDelay: `${b.delay}s` }}
          />
        </div>
      ))}
    </div>
  )
}
