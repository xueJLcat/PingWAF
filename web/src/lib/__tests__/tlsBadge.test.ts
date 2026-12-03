import { describe, expect, it } from 'vitest'
import { tlsBadgeState } from '../tlsBadge'

/**
 * A pending ACME order still serves the generated self-signed leaf, so the
 * badge must say "self-signed" — the state the browser reacts to — not
 * "pending". Getting the order wrong makes a site that warns in every browser
 * look healthy.
 */
describe('tlsBadgeState', () => {
  it('reports no HTTPS when the posture is missing or off', () => {
    expect(tlsBadgeState(null)).toBe('disabled')
    expect(
      tlsBadgeState({
        https_enabled: false,
        serving_self_signed: false,
        certificate_status: null,
        expires_at: null,
      }),
    ).toBe('disabled')
  })

  it('reports self-signed while the generated leaf serves', () => {
    expect(
      tlsBadgeState({
        https_enabled: true,
        serving_self_signed: true,
        certificate_status: 'pending',
        expires_at: null,
      }),
    ).toBe('selfSigned')
  })

  it('reports pending only when a selected certificate is not serving yet', () => {
    expect(
      tlsBadgeState({
        https_enabled: true,
        serving_self_signed: false,
        certificate_status: 'pending',
        expires_at: null,
      }),
    ).toBe('pending')
  })

  it('reports failed and expired distinctly', () => {
    const base = {
      https_enabled: true,
      serving_self_signed: false,
      expires_at: null,
    }
    expect(tlsBadgeState({ ...base, certificate_status: 'failed' })).toBe('failed')
    expect(tlsBadgeState({ ...base, certificate_status: 'expired' })).toBe('expired')
  })

  it('treats a served inline certificate as trusted', () => {
    expect(
      tlsBadgeState({
        https_enabled: true,
        serving_self_signed: false,
        certificate_status: null,
        expires_at: null,
      }),
    ).toBe('trusted')
  })
})