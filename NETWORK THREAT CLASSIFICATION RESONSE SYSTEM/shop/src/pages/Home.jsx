import { useEffect, useMemo, useState } from 'react'
import { api } from '../api.js'
import { useFetch } from '../hooks/useFetch.js'
import ProductGrid from '../components/ProductGrid.jsx'
import LoadingSpinner from '../components/LoadingSpinner.jsx'
import ServiceUnavailableBanner from '../components/ServiceUnavailableBanner.jsx'

export default function Home() {
  const [category, setCategory] = useState('All')
  const [sortBy, setSortBy] = useState('featured')
  const [wlTick, setWlTick] = useState(0)

  const { data: products, loading, error } = useFetch((signal) => api.products(signal), [], { pollMs: 4000 })
  const { data: session } = useFetch((signal) => api.session(signal), [wlTick])

  useEffect(() => {
    const bump = () => setWlTick((n) => n + 1)
    window.addEventListener('wishlist-updated', bump)
    return () => window.removeEventListener('wishlist-updated', bump)
  }, [])

  const categories = useMemo(() => {
    if (!products) return ['All']
    return ['All', ...new Set(products.map((p) => p.category))]
  }, [products])

  const filtered = useMemo(() => {
    if (!products) return []
    const list = category === 'All' ? [...products] : products.filter((p) => p.category === category)
    if (sortBy === 'price-asc') list.sort((a, b) => a.price - b.price)
    else if (sortBy === 'price-desc') list.sort((a, b) => b.price - a.price)
    else if (sortBy === 'rating') list.sort((a, b) => (b.avg_rating || 0) - (a.avg_rating || 0))
    return list
  }, [products, category, sortBy])

  return (
    <div className="page">
      <div className="hero">
        <div>
          <span className="hero-pill">NetGuard Threat-Detection Storefront</span>
          <h1>Welcome to ShopNest</h1>
          <p>Curated electronics, fashion, fitness gear, and home essentials — with live reviews, wishlist, and order tracking.</p>
        </div>
      </div>

      {error && <ServiceUnavailableBanner />}
      {!error && loading && !products && <LoadingSpinner label="Loading products…" />}

      {!error && products && (
        <>
          <div className="catalog-toolbar">
            <div className="category-pills">
              {categories.map((cat) => (
                <button
                  key={cat}
                  type="button"
                  className={`pill-btn ${category === cat ? 'active' : ''}`}
                  onClick={() => setCategory(cat)}
                >
                  {cat}
                </button>
              ))}
            </div>
            <select
              className="sort-select"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value)}
              aria-label="Sort products"
            >
              <option value="featured">Sort: Featured</option>
              <option value="price-asc">Price: Low to High</option>
              <option value="price-desc">Price: High to Low</option>
              <option value="rating">Top Rated</option>
            </select>
          </div>
          <ProductGrid products={filtered} wishlistIds={session?.wishlist_ids || []} />
        </>
      )}
    </div>
  )
}
