import { Link, useLocation } from 'react-router-dom'

export default function CheckoutSuccess() {
  const location = useLocation()
  const orderId = location.state?.orderId

  return (
    <div className="page page-narrow">
      <div className="success-card">
        <div className="success-icon">🎉</div>
        <h2>Thank you for your order!</h2>
        {orderId && <p className="order-ref">Order Reference: <strong>#{orderId}</strong></p>}
        <p>Your order has been placed successfully and added to your order history.</p>
        <div className="success-links">
          <Link to="/orders" className="btn-link">View Order History</Link>
          <Link to="/">Continue shopping</Link>
        </div>
      </div>
    </div>
  )
}
