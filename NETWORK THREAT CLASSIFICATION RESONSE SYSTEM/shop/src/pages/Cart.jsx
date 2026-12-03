import { useNavigate } from 'react-router-dom'
import { api } from '../api.js'
import { useFetch } from '../hooks/useFetch.js'
import LoadingSpinner from '../components/LoadingSpinner.jsx'
import ServiceUnavailableBanner from '../components/ServiceUnavailableBanner.jsx'

export default function Cart() {
  const navigate = useNavigate()
  const { data, loading, error } = useFetch((signal) => api.cart(signal), [], { pollMs: 4000 })

  async function handleCheckout() {
    try {
      await api.checkout()
      window.dispatchEvent(new Event('cart-updated'))
      navigate('/checkout-success')
    } catch {
      // backend degraded/blocked -- the page's own polling will already
      // be showing the unavailable banner shortly if this keeps failing
    }
  }

  return (
    <div className="page">
      <h2 className="section-title">Your Cart</h2>

      {error && <ServiceUnavailableBanner />}
      {!error && loading && !data && <LoadingSpinner label="Loading cart…" />}

      {!error && data && data.items.length === 0 && (
        <p className="empty">Your cart is empty.</p>
      )}

      {!error && data && data.items.length > 0 && (
        <>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Product</th>
                  <th>Category</th>
                  <th className="right">Price</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((item, i) => (
                  <tr key={i}>
                    <td>{item.name}</td>
                    <td>{item.category}</td>
                    <td className="right">₹{item.price.toFixed(2)}</td>
                  </tr>
                ))}
              </tbody>
              <tfoot>
                <tr>
                  <th colSpan={2} className="right">Total</th>
                  <th className="right">₹{data.total.toFixed(2)}</th>
                </tr>
              </tfoot>
            </table>
          </div>
          <button onClick={handleCheckout}>Checkout</button>
        </>
      )}
    </div>
  )
}
