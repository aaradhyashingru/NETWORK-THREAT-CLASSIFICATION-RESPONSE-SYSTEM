import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { api } from '../api.js'
import { useFetch } from '../hooks/useFetch.js'
import LoadingSpinner from '../components/LoadingSpinner.jsx'
import ServiceUnavailableBanner from '../components/ServiceUnavailableBanner.jsx'

export default function ProductDetail() {
  const { id } = useParams()
  const [tick, setTick] = useState(0)
  const [adding, setAdding] = useState(false)
  const [addedMsg, setAddedMsg] = useState(false)
  const [rating, setRating] = useState(5)
  const [comment, setComment] = useState('')
  const [reviewErr, setReviewErr] = useState(null)
  const [submitting, setSubmitting] = useState(false)

  const { data, loading, error } = useFetch(
    (signal) => api.productDetail(id, signal),
    [id, tick]
  )
  const { data: session } = useFetch((signal) => api.session(signal), [tick])

  useEffect(() => {
    const bump = () => setTick((n) => n + 1)
    window.addEventListener('wishlist-updated', bump)
    return () => window.removeEventListener('wishlist-updated', bump)
  }, [])

  const product = data?.product
  const reviews = data?.reviews || []
  const wishlisted = (session?.wishlist_ids || []).includes(Number(id))

  async function handleAddCart() {
    setAdding(true)
    try {
      await api.cartAdd(id)
      window.dispatchEvent(new Event('cart-updated'))
      setAddedMsg(true)
      setTimeout(() => setAddedMsg(false), 2000)
    } finally {
      setAdding(false)
    }
  }

  async function handleToggleWishlist() {
    try {
      await api.toggleWishlist(id)
      window.dispatchEvent(new Event('wishlist-updated'))
    } catch {
      // ignore if degraded
    }
  }

  async function handleReviewSubmit(e) {
    e.preventDefault()
    setSubmitting(true)
    setReviewErr(null)
    try {
      await api.addReview(id, { rating, comment })
      setComment('')
      setRating(5)
      setTick((n) => n + 1)
    } catch (err) {
      if (err.status === 403) {
        setReviewErr('Your IP has been blocked by NetGuard due to suspicious activity.')
      } else {
        setReviewErr(err.data?.error || 'Could not post review.')
      }
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="page">
      <Link to="/" className="back-link">← Back to catalog</Link>

      {error && <ServiceUnavailableBanner />}
      {!error && loading && !product && <LoadingSpinner label="Loading product…" />}

      {!error && product && (
        <>
          <div className="detail-card">
            <div className="detail-media">
              <img src={product.image_url} alt={product.name} />
            </div>
            <div className="detail-body">
              <span className="product-category">{product.category}</span>
              <h1>{product.name}</h1>
              <div className="detail-rating-row">
                <span className="product-rating">
                  {product.review_count > 0
                    ? `★ ${product.avg_rating} (${product.review_count} review${product.review_count === 1 ? '' : 's'})`
                    : 'No reviews yet'}
                </span>
                <span className="stock-pill">
                  {product.stock > 0 ? `${product.stock} in stock` : 'Out of stock'}
                </span>
              </div>
              <p className="detail-desc">{product.description}</p>
              <div className="detail-price">₹{product.price.toFixed(2)}</div>
              <div className="detail-actions">
                <button onClick={handleAddCart} disabled={adding || product.stock === 0}>
                  {adding ? 'Adding…' : addedMsg ? '✓ Added to Cart' : 'Add to Cart'}
                </button>
                <button
                  type="button"
                  className={`btn-outline ${wishlisted ? 'wishlisted' : ''}`}
                  onClick={handleToggleWishlist}
                >
                  {wishlisted ? '♥ Saved in Wishlist' : '♡ Save to Wishlist'}
                </button>
              </div>
            </div>
          </div>

          <section className="reviews-section">
            <h2 className="section-title">Customer Reviews ({reviews.length})</h2>

            <div className="reviews-grid">
              <div className="review-form-card">
                <h3>Write a Review</h3>
                {!session?.user ? (
                  <p className="empty">
                    <Link to="/login">Log in</Link> or <Link to="/register">create an account</Link> to post a review.
                  </p>
                ) : (
                  <form onSubmit={handleReviewSubmit}>
                    {reviewErr && <div className="alert alert-danger">{reviewErr}</div>}
                    <label>
                      Rating
                      <select value={rating} onChange={(e) => setRating(Number(e.target.value))}>
                        <option value={5}>★★★★★ (5 - Excellent)</option>
                        <option value={4}>★★★★☆ (4 - Good)</option>
                        <option value={3}>★★★☆☆ (3 - Average)</option>
                        <option value={2}>★★☆☆☆ (2 - Fair)</option>
                        <option value={1}>★☆☆☆☆ (1 - Poor)</option>
                      </select>
                    </label>
                    <label>
                      Comment
                      <textarea
                        rows={3}
                        placeholder="Share your experience with this product…"
                        value={comment}
                        onChange={(e) => setComment(e.target.value)}
                      />
                    </label>
                    <button type="submit" disabled={submitting}>
                      {submitting ? 'Submitting…' : 'Post Review'}
                    </button>
                  </form>
                )}
              </div>

              <div className="review-list">
                {reviews.length === 0 ? (
                  <p className="empty">Be the first to review this product.</p>
                ) : (
                  reviews.map((r) => (
                    <div key={r.id} className="review-item">
                      <div className="review-item-head">
                        <strong>{r.username}</strong>
                        <span className="product-rating">{'★'.repeat(r.rating)}{'☆'.repeat(5 - r.rating)}</span>
                      </div>
                      <p>{r.comment}</p>
                      <span className="review-date">
                        {new Date(r.created_at * 1000).toLocaleDateString()}
                      </span>
                    </div>
                  ))
                )}
              </div>
            </div>
          </section>
        </>
      )}
    </div>
  )
}
