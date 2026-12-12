import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api.js'

function ProductCard({ product, wishlisted, onAdded }) {
  const [adding, setAdding] = useState(false)
  const [toggling, setToggling] = useState(false)

  async function handleAdd() {
    setAdding(true)
    try {
      const result = await api.cartAdd(product.id)
      onAdded?.(result.cart_count)
      window.dispatchEvent(new Event('cart-updated'))
    } catch {
      // swallow -- surrounding page polling shows the unavailable banner if degraded/blocked
    } finally {
      setAdding(false)
    }
  }

  async function handleWishlist(e) {
    e.preventDefault()
    if (toggling) return
    setToggling(true)
    try {
      await api.toggleWishlist(product.id)
      window.dispatchEvent(new Event('wishlist-updated'))
    } catch {
      // ignore if degraded/blocked
    } finally {
      setToggling(false)
    }
  }

  return (
    <div className="product-card">
      <div className="product-media">
        <Link to={`/product/${product.id}`}>
          <img src={product.image_url} alt={product.name} />
        </Link>
        <button
          type="button"
          className={`wishlist-btn ${wishlisted ? 'active' : ''}`}
          onClick={handleWishlist}
          disabled={toggling}
          title={wishlisted ? 'Remove from wishlist' : 'Save to wishlist'}
          aria-label={wishlisted ? 'Remove from wishlist' : 'Save to wishlist'}
        >
          {wishlisted ? '♥' : '♡'}
        </button>
      </div>
      <div className="product-card-body">
        <div className="product-meta-row">
          <span className="product-category">{product.category}</span>
          {product.review_count > 0 && (
            <span className="product-rating">★ {product.avg_rating} ({product.review_count})</span>
          )}
        </div>
        <Link to={`/product/${product.id}`} className="product-title-link">
          <h3>{product.name}</h3>
        </Link>
        <p className="product-desc">{product.description}</p>
        <div className="product-footer">
          <span className="product-price">₹{product.price.toFixed(2)}</span>
          <button onClick={handleAdd} disabled={adding || product.stock === 0}>
            {product.stock === 0 ? 'Out of stock' : adding ? 'Adding…' : 'Add to Cart'}
          </button>
        </div>
      </div>
    </div>
  )
}

export default function ProductGrid({ products, wishlistIds = [], onCartChange }) {
  if (!products || products.length === 0) {
    return <p className="empty">No products found.</p>
  }
  const wishlistSet = new Set(wishlistIds)
  return (
    <div className="product-grid">
      {products.map((p) => (
        <ProductCard
          key={p.id}
          product={p}
          wishlisted={wishlistSet.has(p.id)}
          onAdded={onCartChange}
        />
      ))}
    </div>
  )
}
