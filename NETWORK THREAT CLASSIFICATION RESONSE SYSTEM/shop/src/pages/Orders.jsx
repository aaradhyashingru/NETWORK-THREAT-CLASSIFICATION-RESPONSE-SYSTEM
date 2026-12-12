import { Link } from 'react-router-dom'
import { api } from '../api.js'
import { useFetch } from '../hooks/useFetch.js'
import LoadingSpinner from '../components/LoadingSpinner.jsx'
import ServiceUnavailableBanner from '../components/ServiceUnavailableBanner.jsx'

export default function Orders() {
  const { data, loading, error } = useFetch((signal) => api.orders(signal), [], { pollMs: 5000 })
  const orders = data?.orders || []

  return (
    <div className="page">
      <h2 className="section-title">Order History</h2>

      {error && <ServiceUnavailableBanner />}
      {!error && loading && !data && <LoadingSpinner label="Loading orders…" />}

      {!error && data && orders.length === 0 && (
        <div className="empty-card">
          <p className="empty">You have not placed any orders yet.</p>
          <Link to="/" className="btn-link">Start shopping</Link>
        </div>
      )}

      {!error && orders.length > 0 && (
        <div className="orders-list">
          {orders.map((order) => (
            <div key={order.id} className="order-card">
              <div className="order-card-head">
                <div>
                  <strong>Order #{order.id}</strong>
                  <span className="muted-sm">
                    {' · '}
                    {new Date(order.created_at * 1000).toLocaleString()}
                  </span>
                </div>
                <span className={`order-status status-${order.status.toLowerCase()}`}>
                  {order.status}
                </span>
              </div>
              <div className="order-meta">
                <span>Ship to: {order.shipping_address || 'Default Delivery Address'}</span>
                <span>Payment: {order.payment_method}</span>
              </div>
              <div className="order-items">
                {order.items.map((item, idx) => (
                  <div key={idx} className="order-item-row">
                    <Link to={`/product/${item.product_id}`}>{item.product_name}</Link>
                    <span>× {item.quantity}</span>
                    <strong>₹{(item.price * item.quantity).toFixed(2)}</strong>
                  </div>
                ))}
              </div>
              <div className="order-total-row">
                <span>Order Total</span>
                <strong>₹{order.total.toFixed(2)}</strong>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
