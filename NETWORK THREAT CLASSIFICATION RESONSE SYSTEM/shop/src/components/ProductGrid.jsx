import { useState } from 'react'
import { api } from '../api.js'

function ProductCard({ product, onAdded }) {
  const [adding, setAdding] = useState(false)

  async function handleAdd() {
    setAdding(true)
    try {
      const result = await api.cartAdd(product.id)
      onAdded?.(result.cart_count)
      window.dispatchEvent(new Event('cart-updated'))
    } catch {
      // swallow -- if the backend is degraded/blocked the click just
      // won't register; the surrounding page's own fetch will already be
      // showing the unavailable banner in that case.
    } finally {
      setAdding(false)
    }
  }

  return (
    <div className="product-card">
      <img src={product.image_url} alt={product.name} />
      <div className="product-card-body">
        <span className="product-category">{product.category}</span>
        <h3>{product.name}</h3>
        <p className="product-desc">{product.description}</p>
        <div className="product-footer">
          <span className="product-price">₹{product.price.toFixed(2)}</span>
          <button onClick={handleAdd} disabled={adding}>
            {adding ? 'Adding…' : 'Add to Cart'}
          </button>
        </div>
      </div>
    </div>
  )
}

export default function ProductGrid({ products, onCartChange }) {
  if (!products || products.length === 0) {
    return <p className="empty">No products found.</p>
  }
  return (
    <div className="product-grid">
      {products.map((p) => (
        <ProductCard key={p.id} product={p} onAdded={onCartChange} />
      ))}
    </div>
  )
}
