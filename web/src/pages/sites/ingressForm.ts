import type { PortProtocol } from '@/api/sites'
import type { Site, UpdateSiteRequest } from '@/api/types'

export interface IngressDraft {
  additional?: string[]
  listener: string
  agents: string[] | null
  paused: boolean
}

export const defaultIngress: IngressDraft = { listener: '', agents: null, paused: false }

const standardPair = ['http:80', 'https:443']

export function ingressRows(draft: IngressDraft) {
  return draft.listener ? [draft.listener, ...(draft.additional ?? [])] : standardPair
}

export function changeIngressRows(draft: IngressDraft, rows: string[], terminal: boolean) {
  if (!terminal && rows.length === 2 && standardPair.every(row => rows.includes(row))) {
    return { ...defaultIngress, additional: [], paused: draft.paused }
  }
  return { ...draft, listener: rows[0], additional: rows.slice(1) }
}

export function hasHttpsIngress(site: Pick<Site, 'ingress_port' | 'ingress_protocol' | 'additional_ingresses'>) {
  return !site.ingress_port || site.ingress_protocol === 'https'
    || (site.additional_ingresses ?? []).some(entry => entry.startsWith('https:'))
}

export function allowsCertificateIssuance(site: Pick<Site, 'ingress_port' | 'ingress_protocol' | 'additional_ingresses'> | null | undefined) {
  if (!site) return false
  const primary = (site.ingress_port == null && site.ingress_protocol == null)
    || (site.ingress_port === 80 && site.ingress_protocol === 'http')
    || (site.ingress_port === 443 && site.ingress_protocol === 'https')
  return primary && (site.additional_ingresses ?? []).every((entry) => entry === 'http:80' || entry === 'https:443')
}

type SavedIngress = Pick<Site, 'ingress_protocol' | 'ingress_port' | 'additional_ingresses'>

export function siteListener(site: SavedIngress | null) {
  return site?.ingress_port && site.ingress_protocol ? `${site.ingress_protocol}:${site.ingress_port}` : ''
}

function sameList(a: string[] = [], b: string[] = []) {
  return a.length === b.length && a.every((value, i) => value === b[i])
}

export function ingressRequest(draft: IngressDraft, source: string | SavedIngress, clone = false) {
  const original = typeof source === 'string' ? source : siteListener(source)
  const rows = draft.listener ? [draft.listener, ...(draft.additional ?? [])] : []
  // Keep the saved primary when editing a terminal site with mixed ports.
  const primary = draft.listener === original ? original :
    rows.find(row => !standardPair.includes(row)) ?? draft.listener
  const additional = rows.filter((_, i) => i !== rows.indexOf(primary))
  const changed = primary !== original
  const [scheme, port] = primary.split(':')
  const fields = changed ? {
    ingress_port: draft.listener ? Number(port) : null,
    ingress_protocol: scheme === 'http' || scheme === 'https' ? scheme : null,
  } as const : {}
  return {
    ...fields,
    ...(draft.additional && (typeof source === 'string' || !sameList(additional, source.additional_ingresses))
      ? { additional_ingresses: additional } : {}),
    ...(draft.listener && !clone && draft.agents !== null ? { ingress_agent_ids: draft.agents } : {}),
    ...(!clone && draft.paused ? { status: 'paused' as const } : {}),
  }
}

// A site update replaces every supplied collection. Never replay untouched
// values from the dialog snapshot over changes made in another session.
export function siteEditRequest(
  source: SavedIngress & Pick<Site, 'name' | 'domain' | 'alternate_domains' | 'site_handler'>,
  draft: IngressDraft,
  fields: Pick<UpdateSiteRequest, 'name' | 'domain' | 'alternate_domains' | 'site_handler' | 'static_draft_id'>,
): UpdateSiteRequest {
  const patch: UpdateSiteRequest = ingressRequest(draft, source)
  if (source.name !== fields.name) patch.name = fields.name
  if (source.domain !== fields.domain) patch.domain = fields.domain
  if (!sameList(source.alternate_domains, fields.alternate_domains)) patch.alternate_domains = fields.alternate_domains
  if (fields.static_draft_id) patch.static_draft_id = fields.static_draft_id
  if (fields.site_handler && (fields.static_draft_id || JSON.stringify(fields.site_handler) !== JSON.stringify(source.site_handler))) {
    patch.site_handler = fields.site_handler
  }
  return patch
}

export function validIngressPort(listener: string, adminPort?: number) {
  if (!listener) return true
  if (!/^(http|https):[1-9]\d{0,4}$/.test(listener)) return false
  const port = Number(listener.split(':')[1])
  return Number.isInteger(port) && port > 0 && port <= 65535 &&
    (port !== 80 || listener === 'http:80') && (port !== 443 || listener === 'https:443') && port !== adminPort
}

export function claimedProtocol(port: string, claims?: PortProtocol[]) {
  return claims?.find(claim => claim.port === Number(port))?.protocol
}

export function ingressRowErrors(draft: IngressDraft, adminPort?: number, claims?: PortProtocol[], reservedPorts?: number[], terminal = true) {
  const rows = ingressRows(draft)
  const seen = new Set<number>()
  return rows.map(row => {
    const [scheme, port] = row.split(':')
    const number = Number(port)
    if (reservedPorts?.includes(number) || adminPort === number) return 'pages.sites.infrastructurePort'
    if (!validIngressPort(row)) return 'pages.sites.ingressPortInvalid'
    if (seen.has(number)) return 'pages.sites.duplicatePort'
    seen.add(number)
    if (!terminal && rows.length === 1 && standardPair.includes(row)) return 'pages.sites.proxyStandardPair'
    const claimed = claimedProtocol(port, claims)
    if (claimed && claimed !== scheme) return 'pages.sites.protocolConflict'
  })
}

export function ingressPortError(...args: Parameters<typeof ingressRowErrors>) {
  return ingressRowErrors(...args).find(Boolean)
}
