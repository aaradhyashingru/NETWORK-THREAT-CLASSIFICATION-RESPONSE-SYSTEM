import { Routes, Route } from 'react-router-dom'
import Navbar from './components/Navbar.jsx'
import Home from './pages/Home.jsx'
import Search from './pages/Search.jsx'
import Cart from './pages/Cart.jsx'
import Login from './pages/Login.jsx'
import CheckoutSuccess from './pages/CheckoutSuccess.jsx'
import './App.css'

export default function App() {
  return (
    <div className="shop-shell">
      <Navbar />
      <main>
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/search" element={<Search />} />
          <Route path="/cart" element={<Cart />} />
          <Route path="/login" element={<Login />} />
          <Route path="/checkout-success" element={<CheckoutSuccess />} />
        </Routes>
      </main>
      <footer className="shop-footer">
        ShopNest is a demo storefront built for the NetGuard threat-detection lab.
      </footer>
    </div>
  )
}
