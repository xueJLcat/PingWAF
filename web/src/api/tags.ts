import { apiClient } from './client'
import type { TagList } from './types'

/**
 * Tag vocabulary — `GET /api/v1/tags`.
 *
 * Tags are typed by hand in two editors (agents and a site's delivery scope),
 * so the suggestions come from one place instead of each form inventing its
 * own list.
 */
export const tagsApi = {
  list: () => apiClient.get<TagList>('/tags'),
}

export const tagKeys = {
  all: ['tags'] as const,
}

export default tagsApi
