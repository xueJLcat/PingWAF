import { useQuery } from '@tanstack/react-query'
import type { CreateSiteRequest } from '@/api/types'
import { sitesApi, type IngressOptions } from '@/api/sites'
import { ingressPortError, ingressRequest, ingressRows, type IngressDraft } from '@/pages/sites/ingressForm'

export interface SiteForm {
  name: string
  domain: string
  aliases: string
  certificate: string
  ingress: IngressDraft
}
export function initialForm(site?: Partial<CreateSiteRequest> | null): SiteForm {
  return {
    name: site?.name ?? '',
    domain: site?.domain ?? '',
    aliases: site?.alternate_domains?.join('\n') ?? '',
    certificate: site?.certificate_id ?? '',
    ingress: {
      listener: site?.ingress_port ? site.ingress_protocol + ':' + site.ingress_port : 'http:80',
      additional: site?.additional_ingresses ?? [],
      agents: site?.ingress_agent_ids ?? null,
      paused: site?.status === 'paused',
    },
  }
}
export function usesTls(ingress: IngressDraft) {
  return ingressRows(ingress).some((entry) => entry.startsWith('https:'))
}
export function formRequest(form: SiteForm): CreateSiteRequest {
  return {
    name: form.name.trim(),
    domain: form.domain.trim(),
    alternate_domains: form.aliases.split(/[\s,]+/).filter(Boolean),
    ...ingressRequest(form.ingress, ''),
    ...(form.certificate && usesTls(form.ingress) ? { certificate_id: form.certificate } : {}),
  }
}
export function useIngress(siteId?: string, enabled = true) {
  return useQuery({
    queryKey: ['static-sites', 'ingress', siteId ?? null],
    queryFn: () => sitesApi.ingressOptions(siteId),
    enabled,
    refetchInterval: 20000,
  })
}
export function invalidForm(form: SiteForm, options?: IngressOptions) {
  return (
    !form.name.trim() ||
    !form.domain.trim() ||
    !options?.writes_enabled ||
    !!ingressPortError(form.ingress, options.admin_port, options.port_protocols, options.reserved_ports)
  )
}
