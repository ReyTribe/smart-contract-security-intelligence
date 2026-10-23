import { defineConfig } from "@playwright/test";

/**
 * Smoke tests for the workbench, run against the local API and frontend with
 * this machine's data (runs, findings and evaluations are discovered through
 * the API, never hard-coded). Uses the installed Chrome: no browser download.
 *
 *   npm run test:e2e            (starts the servers if they are not running)
 */
export default defineConfig({
  testDir: "e2e",
  timeout: 90_000,
  expect: { timeout: 20_000 },
  workers: 1, // settings and programs tests change shared state
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: "http://localhost:3000",
    channel: "chrome",
    colorScheme: "dark",
    trace: "retain-on-failure",
  },
  projects: [
    { name: "desktop", use: { viewport: { width: 1440, height: 1000 } } },
    { name: "mobile", use: { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true }, testMatch: /routes\.spec\.ts/ },
  ],
  webServer: [
    {
      command: "cd .. && .venv/bin/uvicorn scsi.web.api:app --port 8000",
      url: "http://localhost:8000/api/health",
      reuseExistingServer: true,
      timeout: 60_000,
    },
    { command: "npm run dev", url: "http://localhost:3000", reuseExistingServer: true, timeout: 120_000 },
  ],
});
