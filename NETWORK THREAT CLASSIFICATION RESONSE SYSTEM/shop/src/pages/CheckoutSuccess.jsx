import { Link } from 'react-router-dom'

export default function CheckoutSuccess() {
  return (
    <div className="page page-narrow">
      <div className="success-card">
        <div className="success-icon">🎉</div>
        <h2>Thank you for your order!</h2>
        <p>Your order has been placed successfully.</p>
        <Link to="/">Continue shopping</Link>
      </div>
    </div>
  )
}
