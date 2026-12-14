// Thin fetch wrapper for the Flask API. Relative paths go through Vite's
// dev-server proxy (see vite.config.js) to http://127.0.0.1:5050.

async function request(path, options) {
  const res = await fetch(path, options)
  if (!res.ok && res.status !== 409) {
    let msg = `${path} -> ${res.status}`
    try {
      const body = await res.json()
      if (body?.message || body?.error) msg = body.message || body.error
    } catch {
      // keep fallback message
    }
    throw new Error(msg)
  }
  return res.json()
}

export const api = {
  alerts: (limit = 50) => request(`/api/alerts?limit=${limit}`),
  blocks: () => request('/api/blocks'),
  summary: () => request('/api/summary'),
  unblock: (ip) => request(`/api/unblock/${encodeURIComponent(ip)}`, { method: 'POST' }),
  unblockAll: () => request('/api/unblock_all', { method: 'POST' }),
  wireshark: (ip) => request(`/api/wireshark/live/${encodeURIComponent(ip)}`, { method: 'POST' }),
  attackConfig: () => request('/api/attack/config'),
  attackStatus: () => request('/api/attack/status'),
  launchDdos: (severity) => request('/api/attack/ddos', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ severity }) }),
  launchBruteForce: (severity) => request('/api/attack/brute_force', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ severity }) }),
  launchSynFlood: (severity) => request('/api/attack/syn_flood', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ severity }) }),
  launchIcmpFlood: (severity) => request('/api/attack/icmp_flood', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ severity }) }),
  launchPortScan: (severity) => request('/api/attack/port_scan', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ severity }) }),
  launchSqlInjection: (severity) => request('/api/attack/sql_injection', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ severity }) }),
}



