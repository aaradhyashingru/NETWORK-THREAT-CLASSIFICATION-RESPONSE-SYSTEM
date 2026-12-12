import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api } from '../api.js'
import { useFetch } from '../hooks/useFetch.js'
import LoadingSpinner from '../components/LoadingSpinner.jsx'
import ServiceUnavailableBanner from '../components/ServiceUnavailableBanner.jsx'

export default function Cart() {
  const navigate = useNavigate()
  const [tick, setTick] = useState(0)
  const [shippingAddress, setShippingAddress] = useState('221B Baker Street, Bengaluru')
  const [paymentMethod, setPaymentMethod] = useState('UPI / Instant Pay')
  const [placing, setPlacing] = useState(false)

  const { data, loading, error } = useFetch((signal) => api.cart(signal), [tick], { pollMs: 4000 })

  async function handleQuantity(id, nextQty) {
    try {
      await api.cartUpdate(id, nextQty)
      window.dispatchEvent(new Event('cart-updated'))
      setTick((n) => n + 1)
    } catch {
      // ignore if degraded
    }
  }

  async function handleRemove(id) {
    try {
      await api.cartRemove(id)
      window.dispatchEvent(new Event('cart-updated'))
      setTick((n) => n + 1)
    } catch {
      // ignore if degraded
    }
  }

  async function handleCheckout(e) {
    e.preventDefault()
    setPlacing(true)
    try {
      const res = await api.checkout({
        shipping_address: shippingAddress,
        payment_method: paymentMethod,
      })
      window.dispatchEvent(new Event('cart-updated'))
      navigate('/checkout-success', { state: { orderId: res?.order_id } })
    } catch {
      // backend degraded/blocked -- polling shows the unavailable banner
    } finally {
      setPlacing(false)
    }
  }

  const lineItems = data?.line_items || []

  return (
    <div className="page">
      <h2 className="section-title">Your Cart</h2>

      {error && <ServiceUnavailableBanner />}
      {!error && loading && !data && <LoadingSpinner label="Loading cart…" />}

      {!error && data && lineItems.length === 0 && (
        <div className="empty-card">
          <p className="empty">Your cart is empty.</p>
          <Link to="/" className="btn-link">Explore the catalog</Link>
        </div>
      )}

      {!error && data && lineItems.length > 0 && (
        <div className="cart-layout">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Product</th>
                  <th>Price</th>
                  <th>Qty</th>
                  <th className="right">Subtotal</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {lineItems.map((item) => (
                  <tr key={item.id}>
                    <td>
                      <Link to={`/product/${item.id}`} className="cart-product-cell">
                        <img src={item.image_url} alt={item.name} />
                        <div>
                          <strong>{item.name}</strong>
                          <div className="muted-sm">{item.category}</div>
                        </div>
                      </Link>
                    </td>
                    <td>₹{item.price.toFixed(2)}</td>
                    <td>
                      <div className="qty-controls">
                        <button type="button" onClick={() => handleQuantity(item.id, item.quantity - 1)}>-</button>
                        <span>{item.quantity}</span>
                        <button type="button" onClick={() => handleQuantity(item.id, item.quantity + 1)}>+</button>
                      </div>
                    </td>
                    <td className="right">₹{item.subtotal.toFixed(2)}</td>
                    <td className="right">
                      <button type="button" className="btn-danger-outline" onClick={() => handleRemove(item.id)}>
                        Remove
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
              <tfoot>
                <tr>
                  <th colSpan={3} className="right">Total</th>
                  <th className="right">₹{data.total.toFixed(2)}</th>
                  <th></th>
                </tr>
              </tfoot>
            </table>
          </div>

          <form className="checkout-card" onSubmit={handleCheckout}>
            <h3>Order Summary</h3>
            <label>
              Shipping Address
              <input
                type="text"
                value={shippingAddress}
                onChange={(e) => setShippingAddress(e.target.value)}
                required
              />
            </label>
            <label>
              Payment Method
              <select value={paymentMethod} onChange={(e) => setPaymentMethod(e.target.value)}>
                <option value="UPI / Instant Pay">UPI / Instant Pay</option>
                <option value="Credit / Debit Card">Credit / Debit Card</option>
                <option value="Cash on Delivery">Cash on Delivery</option>
              </select>
            </label>
            <div className="checkout-total-row">
              <span>Grand Total</span>
              <strong>₹{data.total.toFixed(2)}</strong>
            </div>
            <button type="submit" disabled={placing}>
              {placing ? 'Placing Order…' : 'Place Order'}
            </button>
          </form>
        </div>
      )}
    </div>
  )
}
