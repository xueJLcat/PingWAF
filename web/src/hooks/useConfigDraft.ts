import { useState } from 'react'

export function mergeConfigChanges<T extends object>(saved: T, previous: Partial<T>, fields: Partial<T>) {
  const next = { ...previous, ...fields }
  for (const key of Object.keys(fields) as (keyof T)[]) {
    if (JSON.stringify(fields[key]) === JSON.stringify(saved[key])) delete next[key]
  }
  return next
}

/** Keep the changed fields over the latest successful server response. */
export function useConfigDraft<T extends object>(saved: T | undefined) {
  const [changes, setChanges] = useState<Partial<T>>({})

  function patch(fields: Partial<T>) {
    if (!saved) return
    setChanges((previous) => mergeConfigChanges(saved, previous, fields))
  }

  return {
    config: saved && { ...saved, ...changes },
    changes,
    dirty: Object.keys(changes).length > 0,
    patch,
    reset: () => setChanges({}),
  }
}
