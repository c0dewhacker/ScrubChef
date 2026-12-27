import { defineConfig, devices } from '@playwright/test'

// Drives the built single file straight from disk, the way it is distributed. Run
// `npm run build` first.
export default defineConfig({
  testDir: './tests',
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  reporter: 'list',
  use: { ...devices['Desktop Chrome'], viewport: { width: 1600, height: 950 } },
})
