export default function AttackChart({ counts }) {
  if (!counts || counts.length === 0) {
    return <p className="empty">No alerts yet — launch an attack to see data here.</p>
  }

  const max = Math.max(...counts.map((c) => c.count), 1)

  return (
    <div className="chart">
      {counts.map((c) => (
        <div className="chart-row" key={c.attack_type}>
          <div className="chart-label">{c.attack_type}</div>
          <div className="chart-track">
            <div className="chart-fill" style={{ width: `${(c.count / max) * 100}%` }} />
          </div>
          <div className="chart-count">{c.count}</div>
        </div>
      ))}
    </div>
  )
}
