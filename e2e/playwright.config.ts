import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: '.',
  timeout: 30000,
  use: {
    baseURL: 'http://127.0.0.1:8080',
    headless: true,
  },
  webServer: {
    command: 'python -m http.server -d ../dist 8080',
    url: 'http://127.0.0.1:8080',
    reuseExistingServer: true,
    timeout: 10000,
  },
});
