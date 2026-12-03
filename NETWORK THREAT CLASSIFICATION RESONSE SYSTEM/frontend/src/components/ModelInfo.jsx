import { useEffect, useState } from 'react'

export default function ModelInfo() {
  const [metadata, setMetadata] = useState(null)

  useEffect(() => {
    fetch('/api/models/metadata')
      .then(r => r.json())
      .then(setMetadata)
      .catch(console.error)
  }, [])

  if (!metadata) return null

  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Model</th>
            <th>Algorithm</th>
            <th>Dataset</th>
            <th>F1 Score</th>
            <th>Accuracy</th>
          </tr>
        </thead>
        <tbody>
          {Object.entries(metadata).map(([key, data]) => (
            <tr key={key}>
              <td>{key}</td>
              <td>{data.algorithm}</td>
              <td>{data.dataset}</td>
              <td>{data.metrics?.f1 ? (data.metrics.f1 * 100).toFixed(1) + '%' : '-'}</td>
              <td>{data.metrics?.accuracy ? (data.metrics.accuracy * 100).toFixed(1) + '%' : '-'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
