import { test, expect } from '../fixtures/app'

/**
 * Phase-one authentication split: console users, site identity providers and
 * API keys are separate surfaces, and the retired `/account` hashes forward.
 */
test.describe('authentication navigation', () => {
  test('administrators see the split navigation and old links redirect', async ({
    app,
  }) => {
    const page = app.page
    await page.goto('/dashboard')
    await expect(page.getByRole('link', { name: 'Console auth' })).toBeVisible()
    await expect(page.getByRole('link', { name: 'Site auth' })).toBeVisible()
    await expect(page.getByRole('link', { name: 'API keys' })).toBeVisible()
    await expect(page.getByRole('link', { name: 'Account', exact: true })).toHaveCount(0)

    await page.goto('/admin-auth')
    await expect(
      page.getByRole('heading', { name: 'Console authentication', level: 1 }),
    ).toBeVisible()
    await expect(page.getByText('User management', { exact: true })).toBeVisible()

    await page.goto('/site-auth')
    await expect(
      page.getByRole('heading', { name: 'Site authentication', level: 1 }),
    ).toBeVisible()
    await expect(
      page.getByRole('heading', { name: 'Identity providers', exact: true }),
    ).toBeVisible()
    await expect(
      page.getByRole('heading', { name: 'Visitor accounts', exact: true }),
    ).toBeVisible()

    await page.goto('/api-keys')
    await expect(
      page.getByRole('heading', { name: 'API keys', level: 1 }),
    ).toBeVisible()

    await page.goto('/account#users')
    await expect(page).toHaveURL(/\/admin-auth$/)

    await page.goto('/account#oidc-providers')
    await expect(page).toHaveURL(/\/site-auth#oidc-providers$/)
    await expect(
      page.getByRole('heading', { name: 'Site authentication', level: 1 }),
    ).toBeVisible()

    await page.goto('/account#visitors')
    await expect(page).toHaveURL(/\/site-auth#visitors$/)

    await page.goto('/account#api-keys')
    await expect(page).toHaveURL(/\/api-keys$/)
  })
})

