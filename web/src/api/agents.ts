import { readInventory } from './pagination'
import type { SiteDeployment } from './sites'
import { apiClient } from './client'
import type {
  Site,
  Agent,
  AgentCommandRequest,
  AgentCommandResult,
  AgentEnrollRequest,
  AgentEnrollResponse,
  AgentListQuery,
  AgentSamplesQuery,
  UpdateAgentSitesRequest,
  FlushLogsResult,
  HostSample,
  Page,
} from './types'

/** Reject paths, credentials and malformed bracketed IPs before minting a key. */
export function isAgentEndpoint(value: string): boolean {
  if (!/^https?:\/\/(?:\[[\da-fA-F:.]+\]|[a-zA-Z\d._-]+)(?::\d{1,5})?$/.test(value)) return false
  try {
    const url = new URL(value)
    return url.port !== '0' && !/^[-.]|[.]$|\.\./.test(url.hostname)
  } catch {
    return false
  }
}

// A 2xx from a proxy may contain an HTML page or a partial response. It is
// unsafe to show that as a command or to silently issue a second key.
function checkedEnrollment(data: AgentEnrollResponse): AgentEnrollResponse {
  const nonempty = (s: unknown): s is string => typeof s === 'string' && s.trim().length > 0
  const invalid = new Error('Invalid node enrollment response')
  if (!nonempty(data?.key_id) || !nonempty(data.token) || /\s/.test(data.token) ||
      !nonempty(data.install_command) || !nonempty(data.server_url) || !isAgentEndpoint(data.server_url) ||
      !Array.isArray(data.certificate_sans) || !data.certificate_sans.every(nonempty) ||
      !nonempty(data.certificate_source) ||
      [data.server_ca_pem, data.server_tls_name, data.certificate_warning].some(v => v != null && typeof v !== 'string')) throw invalid

  const pkg = data.agent_package
  if (pkg === undefined) return data
  if (!pkg || !nonempty(pkg.origin) || !isAgentEndpoint(pkg.origin) || !nonempty(pkg.version) ||
      !nonempty(pkg.platform) || !nonempty(pkg.sha256) || !/^[a-f0-9]{64}$/i.test(pkg.sha256)) throw invalid
  const origin = new URL(pkg.origin)
  if (origin.protocol === 'http:' && !/^(localhost|127\.\d+\.\d+\.\d+|\[::1\])$/.test(origin.hostname)) throw invalid

  const visible = [data.install_command, data.server_url, pkg.origin, pkg.version, pkg.platform, pkg.sha256,
    ...data.certificate_sans, data.certificate_warning, data.server_tls_name, data.server_ca_pem]
  if (visible.some(value => value?.includes(data.token))) throw invalid
  return data
}

/**
 * Agents — `/api/v1/agents`.
 *
 * An agent appears in the inventory the first time it connects with an agent
 * API key, so enrolling a node means handing the operator a key and the command
 * that uses it: `POST /agents/enroll` mints that key and returns the ready-to-run
 * command lines.
 */
export const agentsApi = {
  inventory: (query: Omit<AgentListQuery, 'page' | 'page_size'> = {}) =>
    readInventory(page => agentsApi.list({ ...query, page })),
  siteEntries: (id: string, page: number) =>
    apiClient.get<Page<Pick<Site, 'id' | 'domain' | 'status'> & { handler_kind?: string; entries: SiteDeployment['nodes'][number]['entries'] }>>(
      `/agents/${id}/site-entries`, { query: { page, page_size: 10 } }),
  scopeOptions: (id: string) => apiClient.get<Array<Pick<Site,
    'id' | 'name' | 'domain' | 'status' | 'ingress_port' | 'ingress_protocol' | 'additional_ingresses' | 'target_tags' | 'tls'
  > & { assigned: boolean; has_issuer: boolean }>>(`/agents/${id}/sites`),
  list: (query: AgentListQuery = {}) =>
    apiClient.get<Page<Agent>>('/agents', { query: { page_size: 200, ...query } }),

  /**
   * Host probe history, newest first. The agent samples every 5 seconds but the
   * control plane persists one sample per minute and keeps a day of it, so
   * `page_size` is the window size here.
   */
  samples: (id: string, query: AgentSamplesQuery = {}) =>
    apiClient.get<Page<HostSample>>(`/agents/${id}/samples`, {
      query: { page_size: 200, ...query },
    }),

  remove: (id: string) => apiClient.delete<void>(`/agents/${id}`),

  /**
   * Updates the operator-assigned label and/or the tunnel ingress address
   * (`PATCH /agents/{id}`). An omitted field is left alone; an empty string or
   * null clears the display name (falling back to the hostname) or the ingress
   * address (the node stops being offered as a tunnel ingress).
   */
  update: (
    id: string,
    data: {
      display_name?: string | null
      tunnel_ingress_addr?: string | null
      acme_issuer?: boolean
      /** Replaces the whole list; an empty array clears it. */
      tags?: string[]
    },
  ) => apiClient.patch<Agent>(`/agents/${id}`, data),

  /**
   * Sets the sites the agent serves. `all` keeps the historical "every site
   * owned by the API key" behaviour; `selected` narrows the pushed config to
   * `site_ids` (which may be empty for an idle node).
   */
  updateSites: (id: string, data: UpdateAgentSitesRequest) =>
    apiClient.put<Agent>(`/agents/${id}/sites`, data),

  /** Mints an agent key and returns the command that brings a node online. */
  enroll: (data: AgentEnrollRequest = {}) =>
    apiClient.post<AgentEnrollResponse>('/agents/enroll', data).then(checkedEnrollment),

  /**
   * Queues a command for the agent. Answers `202` immediately; `delivered` is
   * true when the agent holds an open stream, otherwise it is `queued` and sent
   * on the next heartbeat.
   */
  sendCommand: (id: string, data: AgentCommandRequest) =>
    apiClient.post<AgentCommandResult>(`/agents/${id}/commands`, data),

  /**
   * Asks every agent to push whatever access/security logs sit in its
   * buffer right now (`POST /agents/flush-logs`, admin only). Only logs
   * already in an agent's buffer are affected — entries the channel dropped
   * when it was full are gone for good.
   */
  flushLogs: () => apiClient.post<FlushLogsResult>('/agents/flush-logs'),
}

// Send only the assignment fields the operator saw, never the rest of the agent record.
export function assignmentSnapshot({ site_scope, site_id, site_ids, tags }: Agent) {
  return { site_scope, site_id, site_ids, tags }
}

/** Status ordering used for the summary counters. */
export const AGENT_STATUSES = ['online', 'degraded', 'offline'] as const

export function countByStatus(agents: Agent[]): Record<string, number> {
  return agents.reduce<Record<string, number>>((acc, agent) => {
    acc[agent.status] = (acc[agent.status] ?? 0) + 1
    return acc
  }, {})
}

export const agentKeys = {
  all: ['agents'] as const,
  deliveryCandidates: (siteId: string) => [...agentKeys.all, 'delivery-candidates', siteId] as const,
  list: (query?: AgentListQuery) => [...agentKeys.all, 'list', query ?? {}] as const,
  detail: (id: string) => [...agentKeys.all, 'detail', id] as const,
  scope: (id: string) => [...agentKeys.all, 'scope', id] as const,
  samples: (id: string, query?: AgentSamplesQuery) =>
    [...agentKeys.all, 'samples', id, query ?? {}] as const,
}

export default agentsApi
