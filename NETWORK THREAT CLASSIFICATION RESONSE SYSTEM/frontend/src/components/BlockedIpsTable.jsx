function formatTime(ts) {
  return new Date(ts * 1000).toLocaleTimeString()
}

export default function BlockedIpsTable({ blocks, onUnblock, onWireshark }) {
  if (!blocks || blocks.length === 0) {
    return <p className="empty">No IPs currently blocked.</p>
  }

  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>IP</th>
            <th>Reason</th>
            <th>Blocked at</th>
            <th>Expires</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {blocks.map((b) => (
            <tr key={b.ip}>
              <td className="mono">{b.ip}</td>
              <td className="detail" title={b.reason}>{b.reason}</td>
              <td>{formatTime(b.blocked_at)}</td>
              <td>{formatTime(b.expires_at)}</td>
              <td>
                <button onClick={() => onUnblock(b.ip)}>Unblock</button>
                <button style={{ marginLeft: '8px', background: '#3b82f6' }} onClick={() => onWireshark(b.ip)}>Wireshark</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}



