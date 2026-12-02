import { randomUUID } from 'node:crypto'
import { test, expect } from '../fixtures/app'
import { requiredEnv } from '../support/env'

test.use({ actionTimeout: 15_000 })

test('group edits preserve unloaded sites, append concurrently, and roll back together', async ({ app }) => {
  const { page } = app
  const name = `group-${randomUUID()}`
  const domain = `${name}.e2e.test`
  const site = await app.createSite({ name, domain, upstream: requiredEnv('E2E_ORIGIN_URL') })
  const headers = { Authorization: `Bearer ${await page.evaluate(() => localStorage.getItem('pingwaf.token'))}` }
  const base = app.adminUrl('/api/v1/ip-groups')
  let groupUrl = ''
  try {
    const created = await page.request.post(base, {
      headers, data: { name, ip_ranges: ['192.0.2.1'], is_global: false, site_ids: [site] },
    })
    expect(created.status()).toBe(201)
    groupUrl = `${base}/${(await created.json()).id}`
    const sitesUrl = groupUrl + '/sites'
    const siteIds = async () => {
      const response = await page.request.get(sitesUrl, { headers })
      expect(response.ok()).toBe(true)
      return (await response.json()).map((row: { id: string }) => row.id)
    }
    expect(await siteIds()).toEqual([site])
    const appended = await Promise.all(['192.0.2.2', '192.0.2.3', '192.0.2.2'].map(range =>
      page.request.post(groupUrl + '/ranges', { headers, data: { range } })))
    expect(appended.map(response => response.status())).toEqual([200, 200, 200])
    const detail = async () => (await page.request.get(groupUrl, { headers })).json()
    expect((await detail()).ip_ranges.sort()).toEqual(['192.0.2.1', '192.0.2.2', '192.0.2.3'])
    const invalid = await page.request.put(groupUrl, {
      headers, data: { name: 'should-roll-back', site_ids: [site, randomUUID()] },
    })
    expect(invalid.status()).toBe(404)
    expect((await detail()).name).toBe(name)
    expect(await siteIds()).toEqual([site])

    await page.goto(app.adminUrl('/ip-groups'))
    let release!: () => void
    let handled!: () => void
    const gate = new Promise<void>(resolve => { release = resolve })
    const completed = new Promise<void>(resolve => { handled = resolve })
    await page.route(sitesUrl, async route => {
      await gate
      try { await route.continue() } finally { handled() }
    }, { times: 1 })
    const dialog = page.getByRole('dialog', { name: 'Edit IP Group' })
    const renamed = name + '-edited'
    try {
      const loading = page.waitForRequest(sitesUrl)
      await page.getByRole('row').filter({ hasText: name }).getByRole('button', { name: 'Edit' }).click()
      await loading
      await dialog.getByRole('textbox', { name: 'Name', exact: true }).fill(renamed)
      const request = page.waitForRequest(req => req.url() === groupUrl && req.method() === 'PUT')
      await dialog.getByRole('button', { name: 'Save' }).click()
      expect((await request).postDataJSON()).toEqual({ name: renamed })
      await expect(dialog).toHaveCount(0)
      expect(await siteIds()).toEqual([site])
    } finally {
      release()
    }
    await completed
    // A fresh page gives this edit no cached associations to fall back on.
    await page.reload()
    await page.route(sitesUrl, route => route.fulfill({
      status: 503, json: { error: { message: 'temporary association read failure' } },
    }))
    await page.getByRole('row').filter({ hasText: renamed }).getByRole('button', { name: 'Edit' }).click()
    const bound = dialog.getByRole('checkbox', { name: domain, exact: true })
    const retry = dialog.getByRole('button', { name: 'Retry', exact: true })
    await expect(retry).toBeVisible()
    await expect(bound).toHaveCount(0)
    expect(await siteIds()).toEqual([site])
    await page.unroute(sitesUrl)
    await retry.click()
    await expect(bound).toBeChecked()
    await bound.uncheck()
    await dialog.getByRole('button', { name: 'Save' }).click()
    await expect(dialog).toHaveCount(0)
    expect(await siteIds()).toEqual([])
  } finally {
    if (groupUrl) await page.request.delete(groupUrl, { headers })
    await app.deleteSite(domain)
  }
})

test('Bot settings require an initial read and only save edited fields', async ({ app }) => {
  const { page } = app
  const name = `bot-${randomUUID()}`
  const domain = `${name}.e2e.test`
  const site = await app.createSite({ name, domain, upstream: requiredEnv('E2E_ORIGIN_URL') })
  const headers = { Authorization: `Bearer ${await page.evaluate(() => localStorage.getItem('pingwaf.token'))}` }
  const groups = app.adminUrl('/api/v1/ip-groups')
  const config = app.adminUrl(`/api/v1/sites/${site}/bot-protection`)
  let id = ''
  try {
    const group = await page.request.post(groups, { headers, data: { name, ip_ranges: ['192.0.2.1'], is_global: true } })
    expect(group.status()).toBe(201)
    id = (await group.json()).id
    const baseline = { enabled: true, action: 'log', known_bots_whitelist: ['ExistingBot'], ip_verification_enabled: true, verified_ip_group_id: id, dns_verification_enabled: true }
    expect((await page.request.put(config, { headers, data: baseline })).ok()).toBe(true)
    await page.route(config, route => route.fulfill({ status: 503, json: { error: { message: 'temporary read failure' } } }))
    await page.goto(app.adminUrl(`/sites/${site}/security/bot`))
    const retry = page.getByRole('button', { name: 'Retry', exact: true })
    await expect(retry).toBeVisible()
    const save = page.getByRole('button', { name: 'Save', exact: true }).first()
    await expect(save).toBeDisabled()
    await expect(page.getByRole('switch', { name: 'Enable bot protection' })).toHaveCount(0)
    await page.unroute(config)
    await retry.click()
    await page.getByRole('switch', { name: /^DNS verification/ }).click()
    const savePayload = async () => {
      const response = page.waitForResponse(r => r.url() === config && r.request().method() === 'PUT', { timeout: 10_000 })
      await save.click()
      const saved = await response
      expect(saved.ok()).toBe(true)
      return saved.request().postDataJSON()
    }
    expect(await savePayload()).toEqual({ dns_verification_enabled: false })
    const selector = page.getByRole('combobox', { name: 'Verified bot IP group' })
    await expect(selector).toHaveValue(id)
    await selector.selectOption('')
    expect(await savePayload()).toEqual({ verified_ip_group_id: '' })
    await page.reload()
    await expect(selector).toHaveValue('')
    const persisted = await page.request.get(config, { headers })
    expect(await persisted.json()).toMatchObject({ ...baseline, dns_verification_enabled: false, verified_ip_group_id: null })
  } finally {
    if (id) await page.request.delete(`${groups}/${id}`, { headers })
    await app.deleteSite(domain)
  }
})
