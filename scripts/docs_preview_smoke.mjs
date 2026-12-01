import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { launchBrowser } from './browser_tools.mjs';

const base = process.env.NEXUS_LAB_URL;
if (!base || new URL(base).hostname !== '127.0.0.1' || !base.endsWith('/'))
  throw new Error('An owned loopback documentation preview ending in / is required');
const output = process.argv[2];
if (output) mkdirSync(output, { recursive: true });
const browser = await launchBrowser();
try {
  for (const [name, width, height] of [
    ['desktop', 1280, 900],
    ['mobile', 390, 844],
  ]) {
    const context = await browser.newContext({
      viewport: { width, height },
      reducedMotion: 'reduce',
      serviceWorkers: 'block',
    });
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', (error) => errors.push(error.message));
    page.on('response', (response) => {
      if (response.status() >= 400) errors.push(`${response.status()} ${response.url()}`);
    });
    for (const path of ['', 'getting-started/compose', 'reference/configuration', 'guide/inventory']) {
      await page.goto(new URL(path, base).href);
      await page.waitForLoadState('networkidle');
      assert.equal(
        await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
        true,
        `${name}: horizontal page overflow on ${path}`,
      );
      assert.equal(
        await page.locator('img').evaluateAll(
          (images) =>
            images.filter((image) => {
              const rect = image.getBoundingClientRect();
              return (
                rect.top < innerHeight &&
                rect.bottom > 0 &&
                rect.width > 0 &&
                image.complete &&
                image.naturalWidth === 0
              );
            }).length,
        ),
        0,
        `${name}: broken visible image on ${path}`,
      );
      if (output)
        await page.screenshot({ path: join(output, `${name}-${path.replaceAll('/', '-') || 'home'}.png`) });
    }
    await page.goto(base);
    await page.waitForLoadState('networkidle');
    await page.getByRole('button', { name: 'Search', exact: false }).click();
    await page.locator('#localsearch-input').fill('recover');
    await page.getByRole('option').first().waitFor();
    assert.ok((await page.getByRole('option').count()) > 0, 'Local search has no recovery results');
    await page.keyboard.press('Escape');
    if (name === 'desktop') {
      const theme = page.getByRole('switch').first();
      await theme.click();
      await page.waitForFunction(() => document.documentElement.classList.contains('dark'));
      if (output) await page.screenshot({ path: join(output, 'desktop-dark-home.png') });
    }
    assert.deepEqual(errors, []);
    await context.close();
  }
  console.log(
    'Documentation preview passed: desktop/mobile, readable width, real media, local search, dark theme and no page/HTTP errors.',
  );
} finally {
  await browser.close();
}
