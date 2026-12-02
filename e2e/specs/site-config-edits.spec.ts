import { randomUUID } from 'node:crypto'
import type { Locator, Route } from '@playwright/test'
import { expect, test } from '../fixtures/app'
import { requiredEnv } from '../support/env'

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
