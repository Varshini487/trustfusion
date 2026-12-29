import axios from 'axios'

export const API_BASE_URL =
  import.meta.env.VITE_API_URL ??
  (import.meta.env.PROD ? '' : 'http://127.0.0.1:8000')

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 30000,
})

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('tf_token')
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

export function getErrorMessage(error) {
  if (error?.response?.data?.detail) {
    return typeof error.response.data.detail === 'string'
      ? error.response.data.detail
      : JSON.stringify(error.response.data.detail)
  }
  if (error?.code === 'ERR_NETWORK') {
    return 'Cannot connect to the TrustFusion API. If running locally, ensure the FastAPI backend is started on port 8000.'
  }
  return error?.message || 'An unexpected error occurred.'
}

export default api
