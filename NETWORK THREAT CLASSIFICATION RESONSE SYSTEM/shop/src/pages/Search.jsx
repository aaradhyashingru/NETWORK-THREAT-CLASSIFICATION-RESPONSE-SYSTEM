import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { api } from '../api.js'
import { useFetch } from '../hooks/useFetch.js'
import ProductGrid from '../components/ProductGrid.jsx'
import LoadingSpinner from '../components/LoadingSpinner.jsx'
import ServiceUnavailableBanner from '../components/ServiceUnavailableBanner.jsx'

export default function Search() {
  const [params] = useSearchParams()
  const q = params.get('q') || ''
  const [wlTick, setWlTick] = useState(0)

  const { data: products, loading, error } = useFetch(
    (signal) => api.searchProducts(q, signal),
    [q],
    { pollMs: 4000 }
  )
  const { data: session } = useFetch((signal) => api.session(signal), [wlTick])

  useEffect(() => {
    const bump = () => setWlTick((n) => n + 1)
    window.addEventListener('wishlist-updated', bump)
    return () => window.removeEventListener('wishlist-updated', bump)
  }, [])

  return (
    <div className="page">
      <h2 className="section-title">{q ? `Search results for "${q}"` : 'All products'}</h2>

      {error && <ServiceUnavailableBanner />}
      {!error && loading && !products && <LoadingSpinner label="Searching…" />}
      {!error && products && <ProductGrid products={products} wishlistIds={session?.wishlist_ids || []} />}
    </div>
  )
}
