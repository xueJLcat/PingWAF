import { describe, expect, it } from 'vitest'
import { allowsCertificateIssuance, changeIngressRows, defaultIngress, ingressPortError, ingressRequest,
  ingressRowErrors, ingressRows, siteEditRequest } from './ingressForm'

describe('ingress form payload', () => {
  it('uses every actual protocol and port to determine certificate issuance', () => {
    expect(allowsCertificateIssuance({})).toBe(true)
    expect(allowsCertificateIssuance({ ingress_protocol: 'https', ingress_port: 443, additional_ingresses: ['http:80'] })).toBe(true)
    expect(allowsCertificateIssuance({ ingress_protocol: 'http', ingress_port: 80, additional_ingresses: ['https:83'] })).toBe(false)
    expect(allowsCertificateIssuance({ ingress_protocol: 'http', ingress_port: 443 })).toBe(false)
    expect(allowsCertificateIssuance({ ingress_protocol: 'https', ingress_port: 83 })).toBe(false)
  })
  it('checks infrastructure ports for primary, additional and implicit listeners', () => {
    const check = (listener: string, additional: string[] = [], reserved = [5432, 9091]) =>
      ingressPortError({ ...defaultIngress, listener, additional }, 9080, [], reserved)
    expect(check('https:5432')).toBe('pages.sites.infrastructurePort')
    expect(check('http:81', ['http:9091'])).toBe('pages.sites.infrastructurePort')
    expect(check('', [], [80])).toBe('pages.sites.infrastructurePort')
    expect(check('other:81')).toBe('pages.sites.ingressPortInvalid')
    expect(check('http:81:82')).toBe('pages.sites.ingressPortInvalid')
    expect(check('http:81')).toBeUndefined()
  })

  it('checks primary and additional ports against other sites while allowing HTTP sharing', () => {
    const claims = [{ port: 8080, protocol: 'http' as const }]
    const draft = { ...defaultIngress, listener: 'http:8080' }
    expect(ingressPortError(draft, 9080, claims)).toBeUndefined()
    expect(ingressPortError({ ...draft, listener: 'https:8080' }, 9080, claims)).toBe('pages.sites.protocolConflict')
    expect(ingressPortError({ ...draft, listener: 'http:81', additional: ['https:8080'] }, 9080, claims)).toBe('pages.sites.protocolConflict')
    expect(ingressPortError({ ...draft, additional: ['https:8080'] }, 9080, claims)).toBe('pages.sites.duplicatePort')
  })

  it('preserves an unchanged listener and assignments when editing', () => {
    expect(ingressRequest({ ...defaultIngress, listener: 'https:82' }, 'https:82')).toEqual({})
  })

  it('explicitly clears both fields when returning to default', () => {
    expect(ingressRequest(defaultIngress, 'http:81')).toEqual({ ingress_port: null, ingress_protocol: null })
  })

  it('sends the selected agents and permits staging with none', () => {
    expect(ingressRequest({ listener: 'http:81', agents: ['a'], paused: false }, '')).toEqual({
      ingress_port: 81, ingress_protocol: 'http', ingress_agent_ids: ['a'],
    })
    expect(ingressRequest({ listener: 'https:82', agents: [], paused: true }, 'https:82')).toEqual({
      ingress_agent_ids: [], status: 'paused',
    })
  })

  it('changes the clone listener without sending source assignments', () => {
    expect(ingressRequest({ listener: 'http:81', agents: ['a'], paused: true }, 'https:82', true)).toEqual({
      ingress_port: 81, ingress_protocol: 'http',
    })
  })

  it('requires a proxy to keep both standard ports or add a custom port', () => {
    for (const listener of ['http:80', 'https:443']) {
      const draft = { ...defaultIngress, listener }
      expect(ingressPortError(draft, 9080, [], [], false)).toBe('pages.sites.proxyStandardPair')
      expect(ingressPortError(draft, 9080, [], [], true)).toBeUndefined()
      const mixed = { ...draft, additional: ['http:81'] }
      expect(ingressPortError(mixed, 9080, [], [], false)).toBeUndefined()
      expect(ingressRequest(mixed, '')).toEqual({
        ingress_port: 81, ingress_protocol: 'http', additional_ingresses: [listener],
      })
    }
    expect(ingressPortError(defaultIngress, 9080, [], [], false)).toBeUndefined()
  })

  it('identifies each faulty row, keeping the original duplicate usable', () => {
    const draft = { ...defaultIngress, listener: 'http:81', additional: ['http:81', 'http:9080', 'http:', 'http:82'] }
    expect(ingressRowErrors(draft, 9080, [{ port: 82, protocol: 'https' }])).toEqual([
      undefined, 'pages.sites.duplicatePort', 'pages.sites.infrastructurePort',
      'pages.sites.ingressPortInvalid', 'pages.sites.protocolConflict',
    ])
  })

  const original = {
    ingress_protocol: 'http' as const, ingress_port: 80, additional_ingresses: ['https:8443'],
    name: 'Docs', domain: 'docs.example', alternate_domains: ['docs2.example'],
    site_handler: { kind: 'zip' as const, digest: 'old' },
  }
  const draft = { ...defaultIngress, listener: 'http:80', additional: ['https:8443'] }
  const fields = {
    name: original.name, domain: original.domain, alternate_domains: [...original.alternate_domains],
    site_handler: { ...original.site_handler },
  }

  it('keeps the original primary, additional listeners, aliases and release untouched on rename', () => {
    expect(siteEditRequest(original, draft, fields)).toEqual({})
    expect(siteEditRequest(original, draft, { ...fields, name: 'New' })).toEqual({ name: 'New' })
    expect(siteEditRequest(original, draft, { ...fields, alternate_domains: [] })).toEqual({ alternate_domains: [] })
    const release = { site_handler: { kind: 'zip' as const, digest: 'new' }, static_draft_id: 'upload' }
    expect(siteEditRequest(original, draft, { ...fields, ...release })).toEqual(release)
  })

  it('edits a listener without rewriting assignments and allows explicit clears', () => {
    const next = changeIngressRows(draft, ['http:80', 'https:8444'], true)
    expect(siteEditRequest(original, next, fields)).toEqual({ additional_ingresses: ['https:8444'] })
    const clear = changeIngressRows(draft, ['http:80'], true)
    expect(siteEditRequest(original, { ...clear, agents: [] }, fields)).toEqual({
      additional_ingresses: [], ingress_agent_ids: [],
    })
    expect(ingressRequest(clear, original, true)).toEqual({ additional_ingresses: [] })
  })

  it('returns to the implicit proxy pair without losing the pause choice', () => {
    const source = { ingress_port: 81, ingress_protocol: 'http' as const, additional_ingresses: ['https:443'] }
    const reset = changeIngressRows({ ...draft, paused: true, agents: ['node'] }, ['https:443', 'http:80'], false)
    expect(ingressRows(reset)).toEqual(['http:80', 'https:443'])
    expect(ingressRequest(reset, source)).toEqual({
      ingress_port: null, ingress_protocol: null, additional_ingresses: [], status: 'paused',
    })
  })
})
