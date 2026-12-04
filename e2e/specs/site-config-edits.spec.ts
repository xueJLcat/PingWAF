import { randomUUID } from 'node:crypto'
import type { Locator, Route } from '@playwright/test'
import { expect, test } from '../fixtures/app'
import { requiredEnv } from '../support/env'

test('global key exchange defaults keep a draft when another default changes', async ({ app }) => {
  const { page } = app
  const endpoint = app.adminUrl('/api/v1/settings/tls')
  let settings = { id: 1, downstream_pq_mode: 'prefer', upstream_pq_mode: 'prefer' }
  await page.route(endpoint, route => {
    if (route.request().method() === 'PUT') settings = { ...settings, ...route.request().postDataJSON() }
    return route.fulfill({ json: settings })
  })
  const start = Date.now()
  await page.clock.setFixedTime(start)
  await page.goto(app.adminUrl('/settings#tls-pq'))
  const down = page.getByRole('combobox', { name: 'Downstream default' })
  const up = page.getByRole('combobox', { name: 'Upstream default' })
  await down.selectOption('off')
  settings.upstream_pq_mode = 'require'
  await page.clock.setFixedTime(start + 60_000)
  await Promise.all([
    page.waitForResponse(r => r.url() === endpoint && r.request().method() === 'GET'),
    page.evaluate(() => window.dispatchEvent(new Event('visibilitychange'))),
  ])
  await expect(down).toHaveValue('off')
  await expect(up).toHaveValue('require')
  const [response] = await Promise.all([
    page.waitForResponse(r => r.url() === endpoint && r.request().method() === 'PUT'),
    page.locator('#tls-pq').getByRole('button', { name: 'Save' }).click(),
  ])
  expect(response.request().postDataJSON()).toEqual({ downstream_pq_mode: 'off' })
  await expect(up).toHaveValue('require')
})

test('site SSL lists the authorized serving node and issuer on page two', async ({ app }) => {
  const { page } = app
  const domain = `tls-inventory-${randomUUID()}.e2e.test`
  const site = await app.createSite({ name: domain, domain, upstream: requiredEnv('E2E_ORIGIN_URL') })
  const certificate = { id: randomUUID(), site_id: site, domain, auto_renew: true, status: 'active',
    relation: 'owner', has_certificate: true, acme_issuer_agent_id: null }
  const nodes = Array.from({ length: 201 }, (_, i) => ({
    id: randomUUID(), hostname: `tls-node-${i + 1}`, site_scope: 'selected', site_ids: [site], acme_issuer: i === 200,
  }))
  try {
    await page.route(url => url.pathname === '/api/v1/agents' && url.searchParams.get('delivery_candidate_for') === site, route => {
      const pageNumber = Number(new URL(route.request().url()).searchParams.get('page'))
      const start = (pageNumber - 1) * 200
      return route.fulfill({ json: { items: nodes.slice(start, start + 200), page: pageNumber, page_size: 200, total: nodes.length } })
    })
    await page.route(app.adminUrl(`/api/v1/sites/${site}/ssl-settings`), async route => {
      const response = await route.fetch()
      await route.fulfill({ response, json: { ...await response.json(), certificate_id: certificate.id } })
    })
    await page.route(url => url.pathname === `/api/v1/sites/${site}/certificates`, route =>
      route.fulfill({ json: { items: [certificate], page: 1, page_size: 200, total: 1 } }))
    await page.goto(app.adminUrl(`/sites/${site}/ssl`))
    await expect(page.getByRole('checkbox', { name: /tls-node-201\b/ })).toBeChecked()
    const issuer = page.getByRole('combobox', { name: 'Certificate issuer node' })
    await expect(issuer.getByRole('option', { name: 'tls-node-201', exact: true })).toHaveCount(1)
    await expect(issuer.getByRole('option')).toHaveCount(2)
  } finally {
    await app.deleteSite(domain)
  }
})

test('TLS and HTTP cards preserve independent writes and report same-field conflicts', async ({ app }) => {
  const { page } = app
  const domain = `ssl-cards-${randomUUID()}.e2e.test`
  const id = await app.createSite({ name: domain, domain, upstream: requiredEnv('E2E_ORIGIN_URL') })
  const endpoint = app.adminUrl(`/api/v1/sites/${id}/ssl-settings`)
  const headers = { Authorization: `Bearer ${await page.evaluate(() => localStorage.getItem('pingwaf.token'))}` }
  const put = async (data: object) => expect((await page.request.put(endpoint, { headers, data })).ok()).toBe(true)
  const save = async (title: string) => {
    const result = page.waitForResponse(r => r.url() === endpoint && r.request().method() === 'PUT')
    await page.getByRole('heading', { name: title, exact: true }).locator('../..').getByRole('button', { name: 'Save' }).click()
    return result
  }
  try {
    await put({ hsts_enabled: true, hsts_max_age: 100, http1_enabled: true, http2_enabled: true })
    await page.goto(app.adminUrl(`/sites/${id}/ssl`))
    const age = page.getByRole('spinbutton', { name: 'HSTS max-age' })
    await expect(age).toHaveValue('100')
    const http2 = page.getByRole('switch', { name: /^HTTP\/2\b/ })
    await expect(http2).toBeChecked()
    await http2.click()
    await put({ hsts_max_age: 200 })
    const refresh = page.getByRole('heading', { name: 'SSL/TLS', exact: true }).locator('../..')
      .getByRole('button', { name: 'Refresh', exact: true })
    const [refreshed] = await Promise.all([
      page.waitForResponse(r => r.url() === endpoint && r.request().method() === 'GET'),
      refresh.click(),
    ])
    expect(refreshed.ok()).toBe(true)
    await expect(age).toHaveValue('200')
    const updated = await save('Protocols')
    expect(updated.request().postDataJSON()).toEqual({ http2_enabled: false, expected_fields: { http2_enabled: true } })
    expect(await updated.json()).toMatchObject({ hsts_max_age: 200, http2_enabled: false })

    await age.fill('300')
    await put({ hsts_max_age: 400 })
    expect((await save('SSL settings')).status()).toBe(409)
    await expect(age).toHaveValue('300')
    const discard = page.getByRole('button', { name: 'Discard this card’s draft and use current values' })
    await expect(discard).toBeVisible()
    await discard.click()
    await expect(age).toHaveValue('400')
    await age.fill('500')
    expect(await (await save('SSL settings')).json()).toMatchObject({ hsts_max_age: 500, http2_enabled: false })

    const pq = page.getByRole('combobox', { name: 'Post-quantum key exchange', exact: true })
    await expect(pq).toHaveValue('prefer')
    await pq.selectOption('off')
    const pqSaved = await save('SSL settings')
    expect(pqSaved.request().postDataJSON()).toEqual({ pq_mode: 'off', expected_fields: { pq_mode: 'prefer' } })
    expect(await pqSaved.json()).toMatchObject({ pq_mode: 'off', hsts_max_age: 500, http2_enabled: false })
    await pq.selectOption('require')
    await put({ pq_mode: 'prefer' })
    expect((await save('SSL settings')).status()).toBe(409)
    await expect(pq).toHaveValue('require')
    await discard.click()
    await expect(pq).toHaveValue('prefer')
  } finally {
    if (!page.isClosed()) expect((await page.request.delete(app.adminUrl(`/api/v1/sites/${id}`), { headers })).ok()).toBe(true)
  }
})

test('renaming and ungrouping a custom rule preserve a mixed expression', async ({ app }) => {
  const { page } = app
  const domain = `rule-edit-${randomUUID()}.e2e.test`
  const id = await app.createSite({ name: domain, domain, upstream: requiredEnv('E2E_ORIGIN_URL') })
  const base = app.adminUrl(`/api/v1/sites/${id}`)
  const headers = { Authorization: `Bearer ${await page.evaluate(() => localStorage.getItem('pingwaf.token'))}` }
  const expression = 'http.host eq "alpha.test" and http.request.method eq "GET" or http.host eq "beta.test"'
  try {
    const group = await page.request.post(base + '/rule-groups', { headers, data: { name: 'E2E rule group', enabled: false } })
    expect(group.ok()).toBe(true)
    const groupId = (await group.json()).id
    const rule = await page.request.post(base + '/rules', { headers, data: {
      name: 'Mixed rule', expression, description: 'old', group_id: groupId, action: 'log', mode: 'monitor',
    } })
    expect(rule.ok()).toBe(true)
    const endpoint = base + '/rules/' + (await rule.json()).id
    await page.goto(app.adminUrl(`/sites/${id}/security/protection?tab=custom`))
    const dialog = page.getByRole('dialog', { name: 'Edit rule' })
    const edit = async (name: string) => {
      await page.getByRole('row').filter({ hasText: name }).getByRole('button', { name: 'Edit' }).click()
      await expect(dialog).toBeVisible()
    }
    const save = async () => {
      const response = page.waitForResponse(r => r.url() === endpoint && r.request().method() === 'PUT')
      await dialog.getByRole('button', { name: 'Save', exact: true }).click()
      const result = await response
      expect(result.ok()).toBe(true)
      await expect(dialog).toHaveCount(0)
      return result.request().postDataJSON()
    }
    await edit('Mixed rule')
    await expect(dialog.locator('textarea')).toHaveValue(expression)
    await dialog.getByRole('textbox', { name: 'Name' }).fill('Renamed rule')
    expect(await save()).toEqual({ name: 'Renamed rule' })
    await edit('Renamed rule')
    await dialog.getByRole('combobox', { name: 'Group' }).selectOption('')
    await dialog.getByRole('textbox', { name: 'Description' }).fill('')
    expect(await save()).toEqual({ clear_group: true, description: '' })
    const stored = await page.request.get(endpoint, { headers })
    expect(await stored.json()).toMatchObject({ expression, group_id: null, description: null, name: 'Renamed rule' })
  } finally {
    await app.deleteSite(domain)
  }
})

test('IP rules show full counts and can retry the last page and group inventory', async ({ app }) => {
  const { page } = app
  const domain = `ip-pages-${randomUUID()}.e2e.test`
  const id = await app.createSite({ name: domain, domain, upstream: requiredEnv('E2E_ORIGIN_URL') })
  const rules = Array.from({ length: 201 }, (_, i) => ({
    id: randomUUID(), site_id: id, name: `IP rule ${i + 1}`, ip_ranges: ['192.0.2.10'],
    action: 'block', enabled: i < 100, group_id: null, group_name: null, note: null,
    path: '', priority: 0, match_type: 'prefix', created_at: new Date().toISOString(),
  }))
  const groups = Array.from({ length: 51 }, (_, i) => ({ id: randomUUID(), name: `IP group ${i + 1}`, ip_ranges: ['192.0.2.10'] }))
  let failRules = true
  let failGroups = true
  await page.route(app.adminUrl(`/api/v1/sites/${id}/ip-rules`) + '?**', async route => {
    const query = new URL(route.request().url()).searchParams
    const number = Number(query.get('page')), size = Number(query.get('page_size'))
    if (number === 5 && failRules) {
      return route.fulfill({ status: 400, json: { error: { message: 'Last rule page unavailable' } } })
    }
    await route.fulfill({ json: { page: number, page_size: size, total: rules.length, blocked: 100, grouped: 0,
      items: rules.slice((number - 1) * size, number * size) } })
  })
  await page.route(app.adminUrl('/api/v1/ip-groups') + '?**', async route => {
    const number = Number(new URL(route.request().url()).searchParams.get('page'))
    if (number === 2 && failGroups) {
      return route.fulfill({ status: 400, json: { error: { message: 'Last group page unavailable' } } })
    }
    await route.fulfill({ json: { page: number, page_size: 50, total: groups.length,
      items: groups.slice((number - 1) * 50, number * 50) } })
  })
  try {
    await page.goto(app.adminUrl(`/sites/${id}/security/access?tab=ip`))
    await expect(page.getByText('201 rules · 100 blocking')).toBeVisible()
    await page.getByRole('button', { name: '5', exact: true }).click()
    const problem = page.getByText('Last rule page unavailable', { exact: true })
    await expect(problem).toBeVisible()
    failRules = false
    await problem.locator('..').getByRole('button', { name: 'Retry' }).click()
    const last = page.getByRole('row').filter({ hasText: 'IP rule 201' })
    await last.getByRole('button', { name: 'Edit' }).click()
    const dialog = page.getByRole('dialog')
    await expect(dialog.getByRole('textbox', { name: 'Rule name' })).toHaveValue('IP rule 201')
    await dialog.getByRole('button', { name: 'Cancel' }).click()
    await page.getByRole('button', { name: 'Add rule' }).click()
    const groupProblem = dialog.getByText('Last group page unavailable', { exact: true })
    await expect(groupProblem).toBeVisible()
    failGroups = false
    await groupProblem.locator('..').getByRole('button', { name: 'Retry' }).click()
    await dialog.getByRole('combobox', { name: 'IP group' }).selectOption(groups[50].id)
    await expect(dialog.getByRole('combobox', { name: 'IP group' })).toHaveValue(groups[50].id)
    await dialog.getByRole('button', { name: 'Cancel' }).click()
  } finally {
    await app.deleteSite(domain)
  }
})

test('site protection editors require a successful read and only write edited fields', async ({ app }) => {
  const { page } = app
  const name = `forms-${randomUUID()}`
  const domain = `${name}.e2e.test`
  const id = await app.createSite({ name, domain, upstream: requiredEnv('E2E_ORIGIN_URL') })
  const base = app.adminUrl(`/api/v1/sites/${id}/`)
  const headers = { Authorization: `Bearer ${await page.evaluate(() => localStorage.getItem('pingwaf.token'))}` }
  const providerUrl = app.adminUrl('/api/v1/oidc/providers')
  const issuer = new URL('/oidc-fixture', requiredEnv('E2E_ORIGIN_URL')).href
  let createdProvider = ''

  async function put(endpoint: string, data: object) {
    const result = await page.request.put(base + endpoint, { headers, data })
    expect(result.ok(), endpoint + ' ' + await result.text()).toBe(true)
  }

  async function read(endpoint: string) {
    const result = await page.request.get(base + endpoint, { headers })
    expect(result.ok()).toBe(true)
    return result.json()
  }

  async function expectVisitorLogin(withProvider: boolean) {
    const edge = requiredEnv('E2E_EDGE_IP')
    await expect.poll(async () => {
      try {
        const response = await page.request.get(`http://${edge}/_pingwaf/login`, {
          headers: { Host: domain }, maxRedirects: 0, timeout: 5000,
        })
        const html = await response.text()
        return [response.status(), html.includes('Sign in to continue'), html.includes('href="/_pingwaf/oidc"')]
      } catch (error) {
        return String(error)
      }
    }, { timeout: 45_000, intervals: [1000] }).toEqual([200, true, withProvider])
  }

  async function expectProviderRedirect(path: string) {
    await expect.poll(async () => {
      const response = await page.request.get(`http://${requiredEnv('E2E_EDGE_IP')}${path}`, {
        headers: { Host: domain, Accept: 'text/html' }, maxRedirects: 0, timeout: 5000,
      })
      const location = response.headers().location
      if (response.status() < 300 || response.status() >= 400 || !location) return null
      const target = new URL(location, `http://${domain}`)
      return [target.origin + target.pathname, target.searchParams.get('client_id')]
    }, { timeout: 45_000, intervals: [1000] }).toEqual([`${issuer}/authorize`, name])
  }

  async function retryFirstRead(endpoint: string, tab: string, field: Locator) {
    const url = base + endpoint
    const fail = (route: Route) => route.fulfill({ status: 503, json: { error: { message: 'Temporary settings read failure' } } })
    await page.route(url, fail)
    await page.goto(app.adminUrl(`/sites/${id}/security/${tab}`))
    const error = page.getByText('Temporary settings read failure', { exact: true })
    await expect(error).toBeVisible()
    await expect(field).toHaveCount(0)
    await page.unroute(url, fail)
    await error.locator('..').getByRole('button', { name: 'Retry' }).click()
    await expect(field).toBeVisible()
  }

  async function save(endpoint: string, expected: object) {
    const response = page.waitForResponse(r => r.url() === base + endpoint && r.request().method() === 'PUT')
    await page.getByRole('button', { name: 'Save', exact: true }).click()
    const result = await response
    expect(result.request().postDataJSON()).toEqual(expected)
    expect(result.ok(), endpoint + ' ' + await result.text()).toBe(true)
    await expect(page.getByRole('button', { name: 'Save', exact: true })).toBeDisabled()
    return result.json()
  }

  try {
    await put('geo', { enabled: true, countries: ['CH'], blocked_asns: ['AS123'], block_unknown: false })
    const geo = page.getByRole('switch', { name: /Block unknown locations/ })
    await retryFirstRead('geo', 'access?tab=geo', geo)
    await geo.click()
    await save('geo', { block_unknown: true })
    expect(await read('geo')).toMatchObject({ enabled: true, countries: ['CH'], blocked_asns: ['AS123'] })
    await page.getByRole('button', { name: 'Delete AS123' }).click()
    await save('geo', { blocked_asns: [] })

    const basic = 'basic-auth'
    await put(basic, { enabled: false, realm: 'Original', credentials: [{ username: 'operator', password: randomUUID() }] })
    const realm = page.getByRole('textbox', { name: /Realm/ })
    await retryFirstRead(basic, 'access?tab=basic-auth', realm)
    await realm.fill('Revised')
    await save(basic, { realm: 'Revised' })
    expect((await read(basic)).credentials).toEqual([{ username: 'operator', password: '***' }])
    await page.getByRole('button', { name: 'Remove credential' }).click()
    await save(basic, { credentials: [] })

    await put('challenge', { enabled: true, rate_threshold: 430, exempt_paths: ['/health'] })
    const threshold = page.getByRole('spinbutton', { name: /Rate threshold/ })
    await retryFirstRead('challenge', 'protection?tab=cc', threshold)
    await threshold.fill('500')
    await save('challenge', { rate_threshold: 500 })
    expect((await read('challenge')).exempt_paths).toEqual(['/health'])
    await page.getByRole('button', { name: 'Remove /health' }).click()
    await save('challenge', { exempt_paths: [] })
    await put('geo', { enabled: false })
    await put('challenge', { enabled: false })

    await put('oidc', { enabled: false, auth_mode: 'oidc', cookie_secret: randomUUID(), claims_to_headers: [{ claim: 'sub', header: 'X-Visitor' }] })
    const mode = page.getByRole('combobox', { name: /Sign-in method/ })
    await retryFirstRead('oidc', 'access?tab=oidc', mode)
    for (const value of ['local', 'both', 'oidc', 'local']) {
      await mode.selectOption(value)
      await save('oidc', { auth_mode: value })
      await page.reload()
      await expect(mode).toHaveValue(value)
    }
    await page.getByRole('button', { name: 'Remove claim' }).click()
    await save('oidc', { claims_to_headers: [] })
    await page.getByRole('switch', { name: /Gate every request/ }).click()
    await save('oidc', { enabled: true })
    expect(await read('oidc')).toMatchObject({ auth_mode: 'local', enabled: true, provider_id: null, cookie_secret: '***' })
    await expectVisitorLogin(false)

    const provider = await page.request.post(providerUrl, { headers, data: {
      name, enabled: true, issuer, client_id: name,
    } })
    expect(provider.ok()).toBe(true)
    createdProvider = (await provider.json()).id
    await put('oidc', { provider_id: createdProvider })
    await page.reload()
    for (const value of ['both', 'oidc', 'local']) {
      await mode.selectOption(value)
      await save('oidc', { auth_mode: value })
      expect(await read('oidc')).toMatchObject({ auth_mode: value, enabled: true, provider_id: createdProvider })
      if (value !== 'oidc') await expectVisitorLogin(value === 'both')
      if (value !== 'local') await expectProviderRedirect(value === 'both' ? '/_pingwaf/oidc' : '/')
      await page.reload()
      await expect(mode).toHaveValue(value)
    }

    await page.goto(app.adminUrl(`/sites/${id}/basic`))
    const policy = page.getByRole('combobox', { name: /Failover policy/ })
    await expect(policy).toHaveValue('inherit')
    const failPut = (route: Route) => route.request().method() === 'PUT'
      ? route.fulfill({ status: 409, json: { error: { message: 'Temporary write rejection' } } })
      : route.continue()
    await page.route(base + 'failover', failPut)
    const refused = page.waitForResponse(r => r.url() === base + 'failover' && r.status() === 409)
    await policy.selectOption('closed')
    await refused
    await expect(policy).toHaveValue('inherit')
    await page.unroute(base + 'failover', failPut)
    await policy.selectOption('closed')
    await expect(policy).toHaveValue('closed')
    expect((await read('failover')).failover_policy).toBe('closed')
    await put('failover', { policy: 'open' })
    await page.reload()
    await expect(policy).toHaveValue('open')
  } finally {
    await app.deleteSite(domain)
    if (createdProvider) await page.request.delete(`${providerUrl}/${createdProvider}`, { headers })
  }
})

test('visitor portal retains hidden sites when an administrator edits the account and grants', async ({ app }) => {
  const { page } = app
  const tag = randomUUID()
  const email = `visitor-${tag}@example.test`
  const originalPassword = randomUUID()
  const replacement = randomUUID()
  const hosts = [`pref-a-${tag}.e2e.test`, `pref-b-${tag}.e2e.test`]
  const ids: string[] = []
  const headers = { Authorization: `Bearer ${await page.evaluate(() => localStorage.getItem('pingwaf.token'))}` }
  const visitors = app.adminUrl('/api/v1/visitors')
  let visitorId = ''
  const portal = await page.context().newPage()

  async function signIn(domain: string, password: string) {
    await expect.poll(async () => {
      await portal.goto(`http://${domain}/_pingwaf/login`)
      return portal.getByRole('heading', { name: 'Sign in to continue' }).isVisible()
    }, { timeout: 45_000, intervals: [1000] }).toBe(true)
    await portal.getByLabel('Email').fill(email)
    await portal.getByLabel('Password').fill(password)
    await portal.getByRole('button', { name: 'Sign in', exact: true }).click()
  }

  async function edit(change: (dialog: Locator) => Promise<void>) {
    await page.locator('#visitors li').filter({ hasText: email }).getByRole('button', { name: 'Edit' }).click()
    const dialog = page.getByRole('dialog')
    await change(dialog)
    const saved = page.waitForResponse(r => r.url() === `${visitors}/${visitorId}` && r.request().method() === 'PUT')
    await dialog.getByRole('button', { name: 'Save' }).click()
    const response = await saved
    expect(response.ok()).toBe(true)
    await expect(dialog).toBeHidden()
    return response.request().postDataJSON()
  }

  const portalRow = (host: string) => portal.locator('.row').filter({ has: portal.getByRole('link', { name: host, exact: true }) })
  try {
    for (const host of hosts) {
      const id = await app.createSite({ name: host, domain: host, upstream: requiredEnv('E2E_ORIGIN_URL') })
      ids.push(id)
      const auth = await page.request.put(app.adminUrl(`/api/v1/sites/${id}/oidc`), {
        headers, data: { auth_mode: 'local', enabled: true, cookie_secret: randomUUID() },
      })
      expect(auth.ok()).toBe(true)
    }
    const create = await page.request.post(visitors, { headers, data: { email, password: originalPassword, site_ids: [ids[0]] } })
    expect(create.ok()).toBe(true)
    visitorId = (await create.json()).id
    await page.goto(app.adminUrl('/account#visitors'))
    await signIn(hosts[0], originalPassword)
    await expect(portal.getByRole('heading', { name: 'Your account' })).toBeVisible()
    const first = portalRow(hosts[0])
    await expect(first.getByRole('checkbox')).toBeChecked()
    await first.locator('label.switch').click()
    await expect(first.getByRole('checkbox')).not.toBeChecked()

    expect(await edit(dialog => dialog.getByLabel('Remark').fill('On-call operator'))).toEqual({ remark: 'On-call operator' })
    await portal.reload()
    await expect(first.getByRole('checkbox')).not.toBeChecked()
    expect(await edit(dialog => dialog.getByLabel('New password').fill(replacement))).toEqual({ password: replacement })
    await portal.getByRole('button', { name: 'Sign out' }).click()
    await signIn(hosts[0], replacement)
    await expect(first.getByRole('checkbox')).not.toBeChecked()

    const second = portalRow(hosts[1])
    expect((await edit(dialog => dialog.getByRole('checkbox', { name: new RegExp(hosts[1]) }).check())).site_ids.sort()).toEqual([...ids].sort())
    await portal.reload()
    await expect(first.getByRole('checkbox')).not.toBeChecked()
    await expect(second.getByRole('checkbox')).toBeChecked()
    expect(await edit(dialog => dialog.getByRole('checkbox', { name: new RegExp(hosts[1]) }).uncheck())).toEqual({ site_ids: [ids[0]] })
    await portal.reload()
    await expect(first.getByRole('checkbox')).not.toBeChecked()
    await expect(second).toHaveCount(0)
    await signIn(hosts[1], replacement)
    await expect(portal.getByText('Email or password is incorrect.', { exact: true })).toBeVisible()
  } finally {
    await portal.close()
    if (visitorId) await page.request.delete(`${visitors}/${visitorId}`, { headers })
    for (const host of hosts.slice(0, ids.length)) await app.deleteSite(host)
  }
})
