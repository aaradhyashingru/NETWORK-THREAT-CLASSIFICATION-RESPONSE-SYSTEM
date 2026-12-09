import { useSearchParams } from 'react-router-dom'
import { api } from '../api.js'
import { useFetch } from '../hooks/useFetch.js'
import ProductGrid from '../components/ProductGrid.jsx'
import LoadingSpinner from '../components/LoadingSpinner.jsx'
import ServiceUnavailableBanner from '../components/ServiceUnavailableBanner.jsx'

export default function Search() {
  const [params] = useSearchParams()
  const q = params.get('q') || ''

  const { data: products, loading, error } = useFetch(
    (signal) => api.searchProducts(q, signal),
    [q],
    { pollMs: 4000 }
  )

  return (
    <div className="page">
      <h2 className="section-title">{q ? `Search results for "${q}"` : 'All products'}</h2>

      {error && <ServiceUnavailableBanner />}
      {!error && loading && !products && <LoadingSpinner label="Searching…" />}
      {!error && products && <ProductGrid products={products} />}
    </div>
  )
}
