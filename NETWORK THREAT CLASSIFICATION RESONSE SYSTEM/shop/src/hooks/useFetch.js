import { useEffect, useRef, useState } from 'react'

const TIMEOUT_MS = 1000
const RETRY_MS = 1500

export function useFetch(fetchFn, deps = [], { pollMs } = {}) {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const retryTimerRef = useRef(null)
  const fetchFnRef = useRef(fetchFn)
  fetchFnRef.current = fetchFn

  const depsKey = JSON.stringify(deps)

  useEffect(() => {
    let cancelled = false

    async function attempt() {
      const controller = new AbortController()
      const abortTimer = setTimeout(() => controller.abort(), TIMEOUT_MS)
      try {
        const result = await fetchFnRef.current(controller.signal)
        clearTimeout(abortTimer)
        if (cancelled) return
        setData(result)
        setError(null)
        setLoading(false)
        if (pollMs) {
          retryTimerRef.current = setTimeout(attempt, pollMs)
        }
      } catch (e) {
        clearTimeout(abortTimer)
        if (cancelled) return
        setLoading(false)
        setError(e)
        retryTimerRef.current = setTimeout(attempt, RETRY_MS)
      }
    }

    attempt()

    return () => {
      cancelled = true
      clearTimeout(retryTimerRef.current)
    }
  }, [depsKey, pollMs])

  return { data, loading, error }
}
