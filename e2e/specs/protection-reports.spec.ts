import { readFile } from 'node:fs/promises'
import { test, expect } from '../fixtures/app'

test('generate a report, download both formats, cancel deletion and then delete it', async ({ app }) => {
  const { page } = app
  const reportResponse = (method: 'GET' | 'POST') => page.waitForResponse(res =>
    new URL(res.url()).pathname === '/api/v1/reports' && res.request().method() === method)
  await page.goto(app.adminUrl('/reports'))
  const generate = page.getByRole('button', { name: 'Generate report', exact: true })
  await expect(generate).toBeEnabled()
  const [created] = await Promise.all([reportResponse('POST'), generate.click()])
  expect(created.ok()).toBeTruthy()
  const id = await created.json()
  expect(id).toMatch(/^[0-9a-f-]{36}$/i)
  const row = page.getByRole('row').filter({ has: page.locator(`[data-report-id="${id}"]`) })
  await expect(row.getByText('Ready', { exact: true })).toBeVisible({ timeout: 90_000 })
  for (const format of ['PDF', 'CSV']) {
    const [download] = await Promise.all([
      page.waitForEvent('download'),
      row.getByRole('button', { name: `Download ${format} report · ${id}`, exact: true }).click(),
    ])
    expect(download.suggestedFilename()).toBe(`pingwaf-${id}.${format.toLowerCase()}`)
    expect(await download.failure()).toBeNull()
    const contents = await readFile(await download.path())
    const prefix = format === 'PDF' ? '%PDF-' : '\uFEFF'
    expect(contents.subarray(0, Buffer.byteLength(prefix)).toString()).toBe(prefix)
    expect(contents.length).toBeGreaterThan(Buffer.byteLength(prefix))
    await download.delete()
  }
  const remove = row.getByRole('button', { name: `Delete report · ${id}`, exact: true })
  const dialog = page.getByRole('dialog', { name: 'Delete report' })
  await remove.click()
  await expect(dialog).toContainText(id)
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await expect(dialog).toBeHidden()
  await expect(row).toBeVisible()
  await remove.click()
  await expect(dialog).toContainText(id)
  await dialog.getByRole('button', { name: 'Delete report' }).click()
  await expect(row).toHaveCount(0)
  const [refreshed] = await Promise.all([reportResponse('GET'), page.reload()])
  expect(refreshed.ok()).toBeTruthy()
  expect(await refreshed.json()).not.toContainEqual(expect.objectContaining({ id }))
  await expect(row).toHaveCount(0)
})
