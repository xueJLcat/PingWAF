import { describe, expect, it } from 'vitest'
import { accountRedirect } from '@/pages/accountRedirect'

describe('accountRedirect', () => {
  it('sends administrators to the console-users page by default', () => {
    expect(accountRedirect('', true)).toEqual({ to: '/admin-auth' })
    expect(accountRedirect('#unknown', true)).toEqual({ to: '/admin-auth' })
  })

  it('preserves the old section anchors for administrators', () => {
    expect(accountRedirect('#users', true)).toEqual({ to: '/admin-auth' })
    expect(accountRedirect('#oidc-providers', true)).toEqual({
      to: '/site-auth',
      hash: '#oidc-providers',
    })
    expect(accountRedirect('#visitors', true)).toEqual({
      to: '/site-auth',
      hash: '#visitors',
    })
    expect(accountRedirect('#api-keys', true)).toEqual({ to: '/api-keys' })
  })

  it('sends non-administrators to their API keys', () => {
    for (const hash of ['', '#users', '#oidc-providers', '#visitors', '#api-keys']) {
      expect(accountRedirect(hash, false)).toEqual({ to: '/api-keys' })
    }
  })
})
