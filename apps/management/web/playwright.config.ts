import { defineConfig } from "@playwright/test";
export default defineConfig({
  testDir: "./tests",
  timeout: 45000,
  workers: 1,
  use: {
    baseURL: process.env.CROSS_E2E_URL ?? "http://127.0.0.1:8080",
    headless: true,
    viewport: { width: 1440, height: 1000 },
    launchOptions: process.env.CROSS_E2E_CHROME
      ? { executablePath: process.env.CROSS_E2E_CHROME }
      : {},
  },
});
