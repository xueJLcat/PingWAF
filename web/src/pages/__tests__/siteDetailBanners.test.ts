import { describe, expect, it } from 'vitest'
import { shouldWarnSelfSigned } from '../siteDetailBanners'

/**
 * A new site is created with HTTPS on and a generated self-signed leaf, and
 * the generated leaf also serves while an ACME order is pending (issue #132).
 * The banner has to follow what the edge presents, not the TLS mode, or it
 * either misses the pending window or keeps warning after a real certificate
 * took over.
 */
describe('shouldWarnSelfSigned', () => {
  it('stays quiet when the site has no TLS posture yet', () => {
    expect(shouldWarnSelfSigned(null)).toBe(false)
    expect(shouldWarnSelfSigned(undefined)).toBe(false)
  })

  it('stays quiet on a plain-HTTP site', () => {
    expect(
      shouldWarnSelfSigned({ https_enabled: false, serving_self_signed: true }),
    ).toBe(false)
  })

  it('warns while the generated leaf is what the edge presents', () => {
    expect(
      shouldWarnSelfSigned({ https_enabled: true, serving_self_signed: true }),
    ).toBe(true)
  })

  it('stops warning once a trusted certificate serves', () => {
    expect(
      shouldWarnSelfSigned({ https_enabled: true, serving_self_signed: false }),
    ).toBe(false)
  })
})