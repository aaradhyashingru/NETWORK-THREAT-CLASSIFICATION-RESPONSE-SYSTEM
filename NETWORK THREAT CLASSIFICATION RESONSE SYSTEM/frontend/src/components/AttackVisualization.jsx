import { useMemo } from 'react'
import './AttackVisualization.css'

const BOT_COUNT = 14
const RADIUS = 140

function polarToXY(angleDeg, radius) {
  const rad = (angleDeg * Math.PI) / 180
  return { x: Math.cos(rad) * radius, y: Math.sin(rad) * radius }
}

// Illustrates the *pattern* of the attack in sync with the real one
// running server-side -- it does not render real packet/request data.
// The live status badge + alerts feed next to this component are what
// reflect NetGuard's actual detection.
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

  if (kind === 'brute_force') {
    return (
      <div className={`viz viz-brute ${active ? 'active' : ''}`}>
        <div className="viz-attacker">
          🧑‍💻
          <span>Attacker</span>
        </div>
        <div className="viz-brute-link">
          <div className="viz-key">🔑</div>
        </div>
        <div className="viz-server">
          🖥️
          <span>ShopNest</span>
        </div>
        {typeof attemptCount === 'number' && (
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
