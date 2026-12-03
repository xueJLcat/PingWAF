import { describe, expect, it } from 'vitest'
import { matchedAgentsForTags, siteDeliveryMode } from '../tags'

/**
 * The tag match is the client-side mirror of the server's `site_is_visible`:
 * a tag-targeted site reaches every agent carrying one of its tags, and an
 * empty target list means "not tag-delivered" rather than "match everything".
 */
describe('siteDeliveryMode', () => {
  it('falls back to the per-agent scope without target tags', () => {
    expect(siteDeliveryMode(undefined)).toBe('agent')
    expect(siteDeliveryMode(null)).toBe('agent')
    expect(siteDeliveryMode([])).toBe('agent')
  })

  it('switches to tag delivery as soon as a tag is set', () => {
    expect(siteDeliveryMode(['region:hk'])).toBe('tags')
  })
})

describe('matchedAgentsForTags', () => {
  const agents = [
    { id: 'a', tags: ['region:hk', 'role:edge'] },
    { id: 'b', tags: ['region:sg'] },
    { id: 'c', tags: [] },
  ]

  it('matches any overlap, not all tags', () => {
    expect(
      matchedAgentsForTags(agents, ['region:hk', 'region:sg']).map((a) => a.id),
    ).toEqual(['a', 'b'])
  })

  it('does not match an agent carrying an unrelated tag', () => {
    expect(matchedAgentsForTags(agents, ['role:edge']).map((a) => a.id)).toEqual([
      'a',
    ])
    expect(matchedAgentsForTags(agents, ['region:us'])).toEqual([])
  })

  it('matches nothing when the site is not tag-delivered', () => {
    expect(matchedAgentsForTags(agents, [])).toEqual([])
  })
})