/** How a site's rules and certificate are delivered to agents. */
export type SiteDeliveryMode = 'agent' | 'tags'

/**
 * A site with target tags is delivered by tag match alone; otherwise each
 * agent's own site scope decides. Mirrors the server's `site_is_visible`.
 */
export function siteDeliveryMode(
  targetTags: readonly string[] | null | undefined,
): SiteDeliveryMode {
  return (targetTags?.length ?? 0) > 0 ? 'tags' : 'agent'
}

/**
 * The agents a tag-targeted site reaches: any overlap between the site's
 * target tags and the agent's tags. Empty `targetTags` matches nothing (the
 * site is not tag-delivered), which is why the caller must branch on the mode
 * first.
 */
export function matchedAgentsForTags<T extends { tags: readonly string[] }>(
  agents: readonly T[],
  targetTags: readonly string[],
): T[] {
  if (targetTags.length === 0) return []
  return agents.filter((agent) =>
    agent.tags.some((tag) => targetTags.includes(tag)),
  )
}