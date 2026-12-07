import { describe, expect, it } from 'vitest'
import { tunnelState } from '../tunnelState'

const tunnel = (status: string, paired: boolean, enabled = true) => ({
  status,
  paired,
  enabled,
})

describe('tunnelState', () => {
  it('reports disabled before it reports pending', () => {
    // Regression: disabling a never-paired tunnel left the badge on
    // "Pending pairing" while the action button said Enable.
    expect(tunnelState(tunnel('disabled', false))).toBe('disabled')
    expect(tunnelState(tunnel('disabled', true))).toBe('disabled')
    expect(tunnelState(tunnel('active', false, false))).toBe('disabled')
  })

  it('reports pending for a tunnel with no credential', () => {
    expect(tunnelState(tunnel('pending', false))).toBe('pending')
    expect(tunnelState(tunnel('active', false))).toBe('pending')
  })

  it('reports active only for a paired, enabled tunnel', () => {
    expect(tunnelState(tunnel('active', true))).toBe('active')
  })
})
