import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as hold } from 'node:timers/promises';
import { launchBrowser } from './browser_tools.mjs';

const url = process.env.NEXUS_LAB_URL;
const output = process.argv[2];
const temp = mkdtempSync(join(tmpdir(), 'nexus-demo-video-'));
const options = {
  viewport: { width: 1280, height: 840 },
  colorScheme: 'dark',
  reducedMotion: 'reduce',
  serviceWorkers: 'block',
};

async function restrict(context) {
  await context.route('**/*', (route) =>
    route
      .request()
      .url()
      .startsWith(url + '/')
      ? route.continue()
      : route.abort(),
  );
}

async function click(page, locator) {
  await locator.scrollIntoViewIfNeeded();
  const box = await locator.boundingBox();
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, { steps: 12 });
  await hold(420);
  await locator.click();
}

const browser = await launchBrowser();
try {
  const auth = await browser.newContext(options);
  await restrict(auth);
  const login = await auth.newPage();
  await login.goto(url + '/login');
  await login.getByLabel('Username', { exact: true }).fill('demo');
  await login.getByLabel('Password', { exact: true }).fill(process.env.NEXUS_LAB_PASSWORD);
  await login.getByRole('button', { name: 'Sign in', exact: true }).click();
  await login.waitForURL('**/dashboard');
  await login.getByRole('link', { name: 'Explorer', exact: true }).waitFor();
  for (const [method, path] of [
    ['POST', '/api/servers'],
    ['POST', '/api/servers/edge/inventory/discover'],
    ['PUT', '/api/servers/edge/inventory/resources/' + 'c'.repeat(64) + '/documentation'],
    ['GET', '/api/servers/edge/files'],
    ['GET', '/ws/terminal/edge'],
  ]) {
    const response = await auth.request.fetch(url + path, { method });
    assert.equal(response.status(), 403, path);
  }
  const storageState = await auth.storageState();
  await auth.close();

  const context = await browser.newContext({
    ...options,
    storageState,
    recordVideo: { dir: temp, size: options.viewport },
  });
  await restrict(context);
  await context.addInitScript(() => {
    let pointer;
    document.addEventListener('pointermove', (event) => {
      if (!pointer) {
        pointer = document.createElement('span');
        Object.assign(pointer.style, {
          position: 'fixed',
          pointerEvents: 'none',
          width: '15px',
          height: '15px',
          border: '2px solid white',
          borderRadius: '50%',
          background: '#6558e8',
          boxShadow: '0 1px 5px #0009',
          zIndex: '99999',
        });
        pointer.setAttribute('aria-hidden', 'true');
        document.body.append(pointer);
      }
      pointer.style.transform = `translate(${event.clientX - 7}px, ${event.clientY - 7}px)`;
      pointer.style.left = '0';
      pointer.style.top = '0';
    });
  });

  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  await page.goto(url + '/dashboard');
  await page.getByText('Edge gateway', { exact: true }).first().waitFor();
  await page.screenshot({ path: join(output, 'dashboard.png') });
  await hold(2600);

  await click(page, page.getByRole('link', { name: 'Servers', exact: true }));
  const host = page.getByRole('link', { name: 'Edge gateway', exact: true });
  await host.waitFor();
  await hold(2000);
  await click(page, host);
  await click(page, page.getByRole('button', { name: 'Inventory', exact: true }));
  await page.getByRole('heading', { name: 'Observed inventory', exact: true }).waitFor();
  await page.getByText('notes-web', { exact: true }).first().waitFor();
  await hold(3400);

  await click(page, page.getByRole('link', { name: 'Explorer', exact: true }));
  await page.getByLabel('Explorer host', { exact: true }).selectOption('edge');
  await click(page, page.getByRole('button', { name: 'Graph', exact: true }));
  await page.getByRole('button', { name: 'Inspect notes-web', exact: true }).waitFor();
  await hold(3500);
  await click(page, page.getByRole('button', { name: 'Inspect notes-web', exact: true }));
  await page.getByRole('region', { name: 'Resource inspection', exact: true }).scrollIntoViewIfNeeded();
  await hold(2500);

  await click(page, page.getByRole('link', { name: 'Search', exact: true }));
  const search = page.getByLabel('Search inventory', { exact: true });
  await click(page, search);
  await search.pressSequentially('notes-web', { delay: 90 });
  await search.press('Enter');
  const result = page.getByRole('region', { name: 'Matching observed resources', exact: true });
  const asset = result.getByRole('button', { name: 'notes-web', exact: true });
  await asset.waitFor();
  await hold(2900);
  await click(page, asset);
  const report = page.getByRole('region', { name: 'Asset report', exact: true });
  await click(page, report.getByRole('button', { name: 'Generate report', exact: true }));
  await click(page, report.getByText('View report text', { exact: true }));
  const reportText = report.getByText(/Latest collection: succeeded/);
  await reportText.scrollIntoViewIfNeeded();
  await hold(3300);
  await click(page, report.getByText('View report text', { exact: true }));
  await click(page, report.getByText('Note history', { exact: true }));
  await click(page, report.getByRole('button', { name: 'Compare revision 1', exact: true }));
  const changes = report.getByLabel('Note changes', { exact: true });
  await changes.scrollIntoViewIfNeeded();
  assert.match(await changes.textContent(), /Check \/health and confirm queued jobs resume/);
  assert.deepEqual(errors, []);
  await hold(5000);

  const video = page.video();
  await context.close();
  const clip = await video.path();
  execFileSync('ffmpeg', [
    '-hide_banner',
    '-loglevel',
    'error',
    '-y',
    '-i',
    clip,
    '-filter_complex_threads',
    '1',
    '-filter_complex',
    '[0:v]fps=6,scale=960:-2:flags=lanczos,mpdecimate=max=5:hi=3500:lo=1200:frac=0.10,split[video][colors];' +
      '[colors]palettegen=max_colors=128:stats_mode=diff[palette];' +
      '[video][palette]paletteuse=dither=bayer:bayer_scale=3:diff_mode=rectangle',
    '-fps_mode',
    'vfr',
    '-loop',
    '0',
    '-final_delay',
    '75',
    join(output, 'navigation.gif'),
  ]);
} finally {
  await browser.close();
  rmSync(temp, { recursive: true, force: true });
}
