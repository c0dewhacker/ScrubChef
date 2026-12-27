import { readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { expect, test, type Download, type Page } from '@playwright/test'

const APP_FILE = new URL('../dist/index.html', import.meta.url)

type RecipeStep = [type: string, config?: object, extra?: object]

const output = (page: Page) => page.getByTestId('output')
const exportButton = (page: Page) => page.getByRole('button', { name: 'Export', exact: true })

const loadRecipe = (page: Page, ...steps: RecipeStep[]) =>
  page.getByLabel('Load recipe').setInputFiles({
    name: 'recipe.json',
    mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify({
      version: 1,
      steps: steps.map(([type, config = {}, extra = {}]) => ({ type, enabled: true, config, ...extra })),
    })),
  })

const exportFiles = async (page: Page) => {
  const downloads: Download[] = []
  page.on('download', (download) => downloads.push(download))
  await exportButton(page).click()
  await expect.poll(() => downloads.length).toBe(2)
  const [redacted, mapping] = await Promise.all(
    downloads.map(async (download) => readFile(await download.path(), 'utf8')))
  return { redacted, mapping }
}

test.beforeEach(async ({ page }) => {
  await page.goto(APP_FILE.href)
  await page.getByRole('button', { name: 'Get Started' }).click()
})

test('redacts input and exports it with a mapping file', async ({ page }) => {
  await loadRecipe(page, ['email'])
  await page.locator('textarea').fill('mail bob@x.com\n  and al@x.com')
  await expect(output(page)).toHaveText(/<EMAIL_2>/)

  const { redacted, mapping } = await exportFiles(page)
  expect(redacted).toBe('mail <EMAIL_1>\n  and <EMAIL_2>')
  expect(mapping).toContain('bob@x.com')
})

test('shows line breaks and indentation in the output', async ({ page }) => {
  await loadRecipe(page, ['email'])
  await page.locator('textarea').fill('one\n    two')
  await expect.poll(() => output(page).innerText()).toBe('one\n    two')
})

test('does not export without input or an enabled step', async ({ page }) => {
  await expect(exportButton(page)).toBeDisabled()
  await page.locator('textarea').fill('bob@x.com')
  await expect(exportButton(page)).toBeDisabled()
  await expect(page.getByText('Not ready to export')).toContainText('turn on a step')

  await page.getByRole('button', { name: /Email Address/ }).click()
  await expect(exportButton(page)).toBeEnabled()
  await page.getByRole('checkbox').uncheck({ force: true })
  await expect(exportButton(page)).toBeDisabled()
})

test('does not export output from before the last change', async ({ page }) => {
  await loadRecipe(page, ['uuid'])
  // Large enough that the run is still going when the next step appears.
  await page.locator('textarea').evaluate((element: HTMLTextAreaElement) => {
    const text = Array.from({ length: 1500 }, (_, i) => `u${i}@x.com ${'pad '.repeat(400)}`).join('\n')
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')!.set!.call(element, text)
    element.dispatchEvent(new Event('input', { bubbles: true }))
  })
  await expect(exportButton(page)).toBeEnabled({ timeout: 20_000 })

  const wasDisabled = await page.evaluate(() => new Promise<boolean>((resolve) => {
    const button = (label: string) =>
      [...document.querySelectorAll('button')].find((b) => b.textContent!.includes(label))!
    const observer = new MutationObserver(() => {
      if (document.querySelectorAll('[title="Remove step"]').length < 2) return
      observer.disconnect()
      resolve(button('Export').disabled)
    })
    observer.observe(document.body, { childList: true, subtree: true })
    button('Email Address').click()
  }))
  expect(wasDisabled).toBe(true)

  await expect(exportButton(page)).toBeEnabled({ timeout: 20_000 })
  expect((await exportFiles(page)).redacted).not.toContain('@x.com')
})

test('reports steps that cannot run and blocks export on errors', async ({ page }) => {
  await loadRecipe(page, ['regex', { pattern: '(?<=secret=)\\w+' }], ['emial'], ['jsonKey'])
  await page.locator('textarea').fill('secret=abc')
  const alerts = page.getByRole('alert')
  await expect(alerts).toHaveCount(3)
  await expect(alerts.nth(0)).toContainText('look-behind are not supported')
  await expect(alerts.nth(1)).toContainText('"emial" is not a known step type')
  await expect(alerts.nth(2)).toContainText('at least one JSON key')
  await expect(exportButton(page)).toBeDisabled()
})

test('recovers after the engine fails', async ({ page }) => {
  await page.locator('textarea').fill('bob@x.com')
  await loadRecipe(page, ['email', {}, { enabled: 'yes' }]) // not a boolean, so the engine rejects it
  await expect(page.getByRole('alert')).toContainText('engine failed')
  await expect(exportButton(page)).toBeDisabled()

  await loadRecipe(page, ['email'])
  await expect(output(page)).toHaveText('<EMAIL_1>')
  await expect(page.getByRole('alert')).toHaveCount(0)
  await expect(exportButton(page)).toBeEnabled()
})

test('leaves the inspection view when its step is gone', async ({ page }) => {
  await loadRecipe(page, ['email'])
  await page.locator('textarea').fill('bob@x.com')
  await page.getByTitle('Inspect Step Changes').click()
  await expect(page.getByText('BEFORE')).toBeVisible()

  await page.getByRole('checkbox').uncheck({ force: true })
  await expect(page.getByText('This step is turned off')).toBeVisible()

  await page.getByTitle('Clear Pipeline').click()
  await expect(page.getByText('Step Inspection')).toHaveCount(0)
  await expect(output(page)).toHaveText('bob@x.com')
})

test('the mapping file shows how and where masked values appear', async ({ page }) => {
  await loadRecipe(page, ['email', { mode: 'mask' }])
  await page.locator('textarea').fill('first\nbob@x.com')
  await expect(output(page)).toContainText('*********')
  const { mapping } = await exportFiles(page)

  await page.setContent(mapping)
  const row = page.locator('#table-body tr')
  await expect(row).toContainText('EMAIL_1')
  await expect(row).toContainText('*********')
  await expect(row).toContainText('Line 2')
})

test('keeps text that only looks like markup apart from tokens', async ({ page }) => {
  await loadRecipe(page, ['email', {}, { label: 'Adressé' }])
  await page.locator('textarea').fill('<ERROR> bob@x.com <img src=x onerror=alert(1)>')
  await expect(output(page)).toHaveText('<ERROR> <ADRESSÉ_1> <img src=x onerror=alert(1)>')
  await expect(output(page).locator('img')).toHaveCount(0)
  await output(page).getByText('<ADRESSÉ_1>').hover()
  await expect(output(page).getByText('Value: bob@x.com')).toBeVisible()
})

test('does not run inside a frame', async ({ page }) => {
  const app = await readFile(fileURLToPath(APP_FILE), 'utf8')
  await page.route('http://app.test/**', (route) => route.fulfill({
    contentType: 'text/html',
    body: route.request().url().endsWith('/app') ? app : '<iframe src="/app"></iframe>',
  }))
  await page.goto('http://app.test/')
  await expect(page.frameLocator('iframe').getByText('does not run inside another page')).toBeVisible()
})

test('raises no console errors or policy violations', async ({ page }) => {
  const messages: string[] = []
  page.on('console', (message) => {
    if (['error', 'warning'].includes(message.type())) messages.push(message.text())
  })
  await page.reload()
  await page.getByRole('button', { name: 'Get Started' }).click()
  await loadRecipe(page, ['email'])
  await page.locator('textarea').fill('bob@x.com')
  await expect(output(page)).toHaveText('<EMAIL_1>')
  expect(messages).toEqual([])
})
