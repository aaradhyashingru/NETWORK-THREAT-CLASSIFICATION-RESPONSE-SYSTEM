export default function ServiceUnavailableBanner() {
  return (
    <div className="unavailable-banner">
      <div className="unavailable-icon">🛡️</div>
      <div>
        <div className="unavailable-title">VaultBank core is temporarily unreachable</div>
        <div className="unavailable-sub">
          High traffic or an active NetGuard security block is preventing requests from completing.
          Retrying automatically…
        </div>
      </div>
    </div>
  )
}
