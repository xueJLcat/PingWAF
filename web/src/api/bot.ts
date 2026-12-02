import { apiClient } from './client'
import type { BotConfig, UpdateBotRequest } from './types'

/**
 * Bot protection — `/api/v1/sites/{siteId}/bot-protection`.
 *
 * One per-site record: the toggle, the User-Agent analysis method, the action
 * for non-browser clients and a whitelist of verified-bot UA substrings. The
 * API accepts partial updates. An explicit empty group ID clears the binding.
 */
export const botApi = {
  get: (siteId: string) => apiClient.get<BotConfig>(`/sites/${siteId}/bot-protection`),

  update: (siteId: string, changes: UpdateBotRequest) =>
    apiClient.put<BotConfig>(`/sites/${siteId}/bot-protection`,
      changes.verified_ip_group_id === null
        ? { ...changes, verified_ip_group_id: '' }
        : changes,
    ),
}

/** Well-known good crawlers offered as one-click whitelist entries. */
export const COMMON_KNOWN_BOTS = [
  'Googlebot',
  'bingbot',
  'DuckDuckBot',
  'YandexBot',
  'Baiduspider',
  'Slackbot',
  'Twitterbot',
  'facebookexternalhit',
]

export const botKeys = {
  all: (siteId: string) => ['sites', siteId, 'bot-protection'] as const,
  config: (siteId: string) => ['sites', siteId, 'bot-protection', 'config'] as const,
}

export default botApi
