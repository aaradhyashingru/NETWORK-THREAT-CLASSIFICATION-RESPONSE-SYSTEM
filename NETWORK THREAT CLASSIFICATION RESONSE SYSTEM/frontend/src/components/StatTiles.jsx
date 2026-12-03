export default function StatTiles({ alerts, blocks, summary }) {
  const alertList = alerts || []
  const blockList = blocks || []
  const summaryList = summary || []

  const activeBlocks = blockList.length
  const recentAlerts = alertList.length
  const highOrCritical = alertList.filter(
    (a) => a.severity === 'HIGH' || a.severity === 'CRITICAL'
  ).length
  const attacks24h = summaryList.reduce((sum, c) => sum + (c.count || 0), 0)

  const tiles = [
    { label: 'Active blocks', value: activeBlocks, tone: activeBlocks > 0 ? 'danger' : 'success' },
    { label: 'Attacks (24h)', value: attacks24h, tone: 'accent' },
    { label: 'High / Critical', value: highOrCritical, tone: highOrCritical > 0 ? 'warning' : 'success' },
    { label: 'Recent alerts', value: recentAlerts, tone: 'neutral' },
  ]

  return (
    <div className="stat-tiles">
      {tiles.map((t) => (
        <div className={`stat-tile stat-tile-${t.tone}`} key={t.label}>
          <div className="stat-tile-value">{t.value}</div>
          <div className="stat-tile-label">{t.label}</div>
        </div>
      ))}
    </div>
  )
}
