import { api } from '../api.js'
import { useFetch } from '../hooks/useFetch.js'
import ProductGrid from '../components/ProductGrid.jsx'
import LoadingSpinner from '../components/LoadingSpinner.jsx'
import ServiceUnavailableBanner from '../components/ServiceUnavailableBanner.jsx'

// Keeps polling every few seconds even after a successful load, so a tab
// that's already open visibly reacts if the backend goes down mid-visit
// (e.g. a DDoS attack launched from the Attacker Panel in another tab).
export default function Home() {
  const { data: products, loading, error } = useFetch((signal) => api.products(signal), [], { pollMs: 4000 })

  return (
    <div className="page">
      <div className="hero">
        <h1>Welcome to ShopNest</h1>
        <p>Your one-stop shop for electronics, fashion, home &amp; more.</p>
      </div>

      {error && <ServiceUnavailableBanner />}
      {!error && loading && !products && <LoadingSpinner label="Loading products…" />}
      {!error && products && <ProductGrid products={products} />}
    </div>
  )
}
