import { useEffect, useRef, useState } from 'react'

// Deliberately tight: normal localhost traffic to this app responds in
// low tens of milliseconds, so 1s is a big safety margin for real usage
// while still tripping reliably under even a moderate flood (empirically,
// ~80 concurrent flood threads pushes legit requests past ~1.1-1.2s on
// Flask's single-threaded dev server -- see attack_simulators/ddos_flood.py).
const TIMEOUT_MS = 1000
const RETRY_MS = 1500

// Wraps an API call with a request timeout and an auto-retry-on-failure
// loop. This is what makes the DDoS "glitch" visible and the recovery
// automatic: while the backend is saturated/blocking, every attempt times
// out and the error state renders; the moment the backend responds again
// (flood stopped, or the block cleared), the very next retry succeeds and
// the page recovers on its own, no manual refresh needed.
//
// fetchFn receives an AbortSignal and must pass it through to fetch (see
// api.js) so a timeout actually cancels the in-flight request.
//
// Pass { pollMs } to also re-fetch on a schedule after a SUCCESS (used by
// the Navbar's connectivity heartbeat) -- without it, the hook is
// one-shot-with-retry: it keeps retrying only until it first succeeds.
export function useFetch(fetchFn, deps = [], { pollMs } = {}) {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const retryTimerRef = useRef(null)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setError(null)

    async function attempt() {
      const controller = new AbortController()
      const abortTimer = setTimeout(() => controller.abort(), TIMEOUT_MS)
      try {
        const result = await fetchFn(controller.signal)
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
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)

  return { data, loading, error }
}
