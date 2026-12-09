import { Routes, Route } from 'react-router-dom'
import Navbar from './components/Navbar.jsx'
import Home from './pages/Home.jsx'
import Search from './pages/Search.jsx'
import Transfer from './pages/Transfer.jsx'
import Login from './pages/Login.jsx'
import './App.css'

export default function App() {
  return (
    <div className="vault-shell">
      <Navbar />
      <main>
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/search" element={<Search />} />
          <Route path="/transfer" element={<Transfer />} />
          <Route path="/cart" element={<Transfer />} />
          <Route path="/login" element={<Login />} />
        </Routes>
      </main>
      <footer className="vault-footer">
        VaultBank Private Digital Banking · Protected by NetGuard AI Intrusion Detection &amp; Response
      </footer>
    </div>
  )
}
