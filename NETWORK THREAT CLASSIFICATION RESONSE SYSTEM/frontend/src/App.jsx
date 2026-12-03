import { useEffect, useState } from 'react'
import { Routes, Route, NavLink } from 'react-router-dom'
import Dashboard from './pages/Dashboard.jsx'
import AttackerPanel from './pages/AttackerPanel.jsx'
import './App.css'

function useTheme() {
  const [theme, setTheme] = useState(() => {
    try {
      return localStorage.getItem('netguard-theme') || 'dark'
    } catch {
      return 'dark'
    }
  })

  useEffect(() => {
    try {
      localStorage.setItem('netguard-theme', theme)
    } catch {}
  }, [theme])

  return [theme, () => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))]
}

export default function App() {
  const [theme, toggleTheme] = useTheme()

  return (
    <div className={"app-shell" + (theme === 'dark' ? ' dark' : '')}>
      <header className="topbar">
        <div className="brand">🛡️ NetGuard</div>
        <nav>
          <NavLink to="/" end className={({ isActive }) => (isActive ? 'active' : '')}>
            Dashboard
          </NavLink>
          <NavLink to="/attack" className={({ isActive }) => (isActive ? 'active' : '')}>
            Attacker Panel
          </NavLink>
          <button type="button" className="theme-toggle" onClick={toggleTheme}>
            {theme === 'dark' ? '☀️ Light' : '🌙 Dark'}
          </button>
        </nav>
      </header>
      <main>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/attack" element={<AttackerPanel />} />
        </Routes>
      </main>
    </div>
  )
}
