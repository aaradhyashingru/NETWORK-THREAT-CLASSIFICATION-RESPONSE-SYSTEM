import { useState } from 'react'
import GlareHover from './GlareHover.jsx'
import DecryptedText from './DecryptedText.jsx'

export default function VirtualCard({ holder = 'ADMIN TREASURY', last4 = '4419', balanceLabel }) {
  const [revealed, setRevealed] = useState(false)

  const cardNumber = revealed
    ? `4532  8910  7741  ${last4}`
    : `••••  ••••  ••••  ${last4}`

  return (
    <GlareHover
      glareColor="#34d399"
      glareOpacity={0.32}
      glareAngle={-40}
      glareSize={38}
      borderRadius="16px"
      style={{ display: 'inline-block', maxWidth: '100%' }}
    >
      <div className="virtual-card">
        <div className="virtual-card-top">
          <span>VAULTBANK PLATINUM</span>
          <span className="pill pill-completed">ACTIVE</span>
        </div>

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div className="card-chip" />
          <button
            type="button"
            className="chip-btn"
            onClick={() => setRevealed((r) => !r)}
          >
            {revealed ? 'Hide PAN' : 'Reveal PAN'}
          </button>
        </div>

        <div className="virtual-card-number mono">
          <DecryptedText
            key={revealed ? 'open' : 'masked'}
            text={cardNumber}
            animateOn="view"
            sequential
            speed={28}
          />
        </div>

        <div className="virtual-card-bottom">
          <div>
            <div style={{ color: '#64748b', fontSize: '0.68rem' }}>CARDHOLDER</div>
            <div style={{ fontWeight: 700, marginTop: '2px' }}>{holder.toUpperCase()}</div>
          </div>
          <div style={{ textAlign: 'right' }}>
            <div style={{ color: '#64748b', fontSize: '0.68rem' }}>{balanceLabel ? 'CHECKING' : 'EXPIRES'}</div>
            <div style={{ fontWeight: 700, marginTop: '2px' }}>{balanceLabel || '09/29'}</div>
          </div>
        </div>
      </div>
    </GlareHover>
  )
}
