import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api.js'
import { useFetch } from '../hooks/useFetch.js'
import LoadingSpinner from '../components/LoadingSpinner.jsx'
import ServiceUnavailableBanner from '../components/ServiceUnavailableBanner.jsx'

export default function Wishlist() {
  const [tick, setTick] = useState(0)
  const { data, loading, error } = useFetch((signal) => api.wishlist(signal), [tick], { pollMs: 4000 })

  useEffect(() => {
    const bump = () => setTick((n) => n + 1)
    window.addEventListener('wishlist-updated', bump)
    return () => window.removeEventListener('wishlist-updated', bump)
  }, [])

  async function handleMoveToCart(id) {
    await api.cartAdd(id)
    await api.toggleWishlist(id)
    window.dispatchEvent(new Event('cart-updated'))
    window.dispatchEvent(new Event('wishlist-updated'))
  }

  async function handleRemove(id) {
    await api.toggleWishlist(id)
    window.dispatchEvent(new Event('wishlist-updated'))
  }

  const items = data?.items || []

  return (
    <div className="page">
      <h2 className="section-title">Your Wishlist</h2>

      {error && <ServiceUnavailableBanner />}
      {!error && loading && !data && <LoadingSpinner label="Loading wishlist…" />}

      {!error && data && items.length === 0 && (
        <div className="empty-card">
          <p className="empty">No saved items yet. Tap the heart icon on any product to save it here.</p>
          <Link to="/" className="btn-link">Browse products</Link>
        </div>
      )}

      {!error && items.length > 0 && (
        <div className="product-grid">
          {items.map((p) => (
            <div key={p.id} className="product-card">
              <Link to={`/product/${p.id}`}>
                <img src={p.image_url} alt={p.name} />
              </Link>
              <div className="product-card-body">
                <span className="product-category">{p.category}</span>
                <Link to={`/product/${p.id}`} className="product-title-link">
                  <h3>{p.name}</h3>
                </Link>
                <p className="product-desc">{p.description}</p>
                <div className="product-footer">
                  <span className="product-price">₹{p.price.toFixed(2)}</span>
                </div>
                <div className="wishlist-actions">
                  <button type="button" onClick={() => handleMoveToCart(p.id)}>
                    Move to Cart
                  </button>
                  <button type="button" className="btn-danger-outline" onClick={() => handleRemove(p.id)}>
                    Remove
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
