export default function ServiceUnavailableBanner() {
  return (
    <div className="unavailable-banner">
      <div className="unavailable-icon">⚠️</div>
      <div>
        <div className="unavailable-title">ShopNest is temporarily unreachable</div>
        <div className="unavailable-sub">
          High traffic or an active security block is preventing requests from completing.
          Retrying automatically…
        </div>
      </div>
    </div>
  )
}
