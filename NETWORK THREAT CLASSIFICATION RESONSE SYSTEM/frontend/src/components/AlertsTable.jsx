function formatTime(ts) {
  return new Date(ts * 1000).toLocaleTimeString()
}

export default function AlertsTable({ alerts }) {
  const visible = alerts || []

  if (visible.length === 0) {
    return <p className="empty">No alerts yet.</p>
  }

  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Time</th>
            <th>Attack</th>
            <th>MITRE ATT&amp;CK</th>
            <th>Severity</th>
            <th>Model</th>
            <th>IP</th>
            <th>Blocked</th>
            <th>Detail</th>
          </tr>
        </thead>
        <tbody>
          {visible.map((a) => (
            <tr key={a.id}>
              <td>{formatTime(a.ts)}</td>
              <td>
                <span className={"badge badge-" + a.attack_type}>{a.attack_type}</span>
              </td>
              <td className="muted-cell">{a.mitre_technique || '-'}</td>
              <td><span className={"badge sev-" + (a.severity || 'LOW')}>{a.severity || '-'}</span></td>
              <td>{a.model_name || a.source}</td>
              <td className="mono">{a.src_ip}</td>
              <td><span className={"badge " + (a.blocked ? "sev-HIGH" : "sev-LOW")}>{a.blocked ? "Yes" : "No"}</span></td>
              <td className="detail" title={a.detail}>{a.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
