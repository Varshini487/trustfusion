import { createContext, useContext, useEffect, useState } from 'react'
import api from '../api/client'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null)
  const [token, setToken] = useState(() => localStorage.getItem('tf_token'))
  const [loading, setLoading] = useState(Boolean(localStorage.getItem('tf_token')))

  useEffect(() => {
    if (!token) {
      setUser(null)
      setLoading(false)
      return
    }
    let mounted = true
    api
      .get('/api/auth/me')
      .then((res) => {
        if (mounted) setUser(res.data)
      })
      .catch(() => {
        if (mounted) {
          localStorage.removeItem('tf_token')
          setToken(null)
          setUser(null)
        }
      })
      .finally(() => {
        if (mounted) setLoading(false)
      })
    return () => {
      mounted = false
    }
  }, [token])

  const login = async (email, password) => {
    const res = await api.post('/api/auth/login', { email, password })
    localStorage.setItem('tf_token', res.data.access_token)
    setToken(res.data.access_token)
    setUser(res.data.user)
    return res.data.user
  }

  const register = async (name, email, password, organization) => {
    const res = await api.post('/api/auth/register', { name, email, password, organization })
    localStorage.setItem('tf_token', res.data.access_token)
    setToken(res.data.access_token)
    setUser(res.data.user)
    return res.data.user
  }

  const updateProfile = async (name, organization) => {
    const res = await api.put('/api/auth/me', { name, organization })
    setUser(res.data)
    return res.data
  }

  const logout = () => {
    localStorage.removeItem('tf_token')
    setToken(null)
    setUser(null)
  }

  return (
    <AuthContext.Provider value={{ user, token, loading, login, register, updateProfile, logout }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  return useContext(AuthContext)
}
