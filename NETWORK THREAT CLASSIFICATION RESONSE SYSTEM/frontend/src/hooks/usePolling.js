import { useEffect, useRef, useState } from 'react'

// Repeatedly calls fetchFn and stores the result, waiting for each call to
// finish before scheduling the next (a setTimeout chain, not setInterval)
// so a slow request never causes overlapping in-flight calls.
export function usePolling(fetchFn, intervalMs, deps = []) {
  const [data, setData] = useState(null)
  const timerRef = useRef(null)

  useEffect(() => {
    let cancelled = false

    async function tick() {
      try {
        const result = await fetchFn()
        if (!cancelled) setData(result)
      } catch {
        // network hiccup / backend not up yet -- just retry next tick
      }
      if (!cancelled) {
        timerRef.current = setTimeout(tick, intervalMs)
      }
    }

    tick()

    return () => {
      cancelled = true
      clearTimeout(timerRef.current)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)

  return data
}
