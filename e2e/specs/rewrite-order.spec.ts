import { randomUUID } from 'node:crypto'
import { expect, test } from '../fixtures/app'
import { requiredEnv } from '../support/env'

test('rewrite rules move across table pages only in execution order', async ({ app }) => {
  const { page } = app
  const name = `rewrite-${randomUUID()}`
  const domain = `${name}.e2e.test`
  const site = await app.createSite({ name, domain, upstream: requiredEnv('E2E_ORIGIN_URL') })
  const endpoint = app.adminUrl(`/api/v1/sites/${site}/rewrite-rules`)
  const headers = { Authorization: `Bearer ${await page.evaluate(() => localStorage.getItem('pingwaf.token'))}` }
  const rules: { name: string, id: string }[] = []
  const row = (i: number) => page.getByRole('row').filter({ has: page.getByText(rules[i].name, { exact: true }) })
  const up = (i: number) => row(i).getByRole('button', { name: 'Move up' })
  const down = (i: number) => row(i).getByRole('button', { name: 'Move down' })
  const moveRequests: string[] = []
  page.on('request', req => {
    if (req.method() === 'POST' && req.url().startsWith(endpoint + '/') && req.url().endsWith('/move')) {
      moveRequests.push(req.url())
    }
  })

  try {
    // Give the last two rules names that sort ahead of the first rule.
    for (let priority = 1; priority <= 26; priority++) {
      const name = `Rule ${String(27 - priority).padStart(2, '0')}`
      const response = await page.request.post(endpoint, { headers, data: {
        name, priority, enabled: false, operations: [],
      } })
      expect(response.status(), name).toBe(201)
      rules.push(await response.json())
    }

    await page.getByRole('link', { name: 'Rewrite Rules', exact: true }).click()
    await expect(up(0)).toBeDisabled()
    await expect(down(0)).toBeEnabled()
    await page.getByRole('columnheader', { name: 'Name', exact: true }).click()
    await expect(row(25)).toBeVisible()
    const arrows = page.getByRole('button', { name: /^Move (up|down)$/ })
    await expect(arrows).toHaveCount(50)
    await expect.poll(() => arrows.evaluateAll(buttons => buttons.every(b => b.matches(':disabled')))).toBe(true)
    expect(moveRequests).toEqual([])

    await page.getByRole('columnheader', { name: 'Priority', exact: true }).click()
    await expect(row(25)).toHaveCount(0)
    await expect(up(24)).toBeEnabled()
    await expect(down(24)).toBeEnabled()
    const moveUrl = endpoint + '/' + rules[24].id + '/move'
    const moving = page.waitForResponse(r => r.url() === moveUrl && r.request().method() === 'POST')
    await down(24).click()
    const moved = await moving
    expect(moved.status()).toBe(204)
    expect(moved.request().postDataJSON()).toEqual({ direction: 'down', neighbor_id: rules[25].id })
    await expect(row(25)).toBeVisible()
    await expect(row(24)).toHaveCount(0)
    await page.getByRole('button', { name: 'Next', exact: true }).click()
    await expect(up(24)).toBeEnabled()
    await expect(down(24)).toBeDisabled()

    const returning = page.waitForResponse(r => r.url() === moveUrl && r.request().method() === 'POST')
    await up(24).click()
    const restored = await returning
    expect(restored.status()).toBe(204)
    expect(restored.request().postDataJSON()).toEqual({ direction: 'up', neighbor_id: rules[25].id })
    await expect(row(25)).toBeVisible()
    await page.getByRole('button', { name: 'Previous', exact: true }).click()
    await expect(row(24)).toBeVisible()
    expect(moveRequests).toEqual([moveUrl, moveUrl])
  } finally {
    await app.deleteSite(domain)
  }
})
