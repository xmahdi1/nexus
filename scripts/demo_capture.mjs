import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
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
  permissions: ['notifications'],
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
  const logo = login.getByRole('img', { name: 'Nexus', exact: true });
  await logo.waitFor();
  await logo.evaluate((image) => image.decode());
  assert.equal(await logo.evaluate((image) => image.naturalWidth), 1254);
  await login.screenshot({ path: join(output, 'login.png') });
  await login.getByLabel('Username', { exact: true }).fill('demo');
  await login.getByLabel('Password', { exact: true }).fill(process.env.NEXUS_LAB_PASSWORD);
  await login.getByRole('button', { name: 'Sign in', exact: true }).click();
  await login.waitForURL('**/dashboard');
  await login.getByRole('link', { name: 'Explorer', exact: true }).waitFor();
  for (const alias of ['edge', 'build', 'archive']) {
    const response = await auth.request.post(url + '/api/servers/' + alias + '/test');
    assert.equal(response.status(), 200);
    assert.equal((await response.json()).ok, true, 'Owned demo SSH fixture is not healthy');
  }
  for (const [method, path] of [
    ['POST', '/api/servers'],
    ['POST', '/api/servers/edge/inventory/discover'],
    ['PUT', '/api/servers/edge/inventory/resources/' + 'd'.repeat(64) + '/documentation'],
    ['GET', '/api/servers/edge/files'],
    ['GET', '/ws/terminal/edge'],
    ['POST', '/api/backups/nexus/policies/' + 'e'.repeat(32) + '/runs'],
    ['POST', '/api/automation/ansible/tokens'],
    ['POST', '/api/servers/not-demo/test'],
  ]) {
    const response = await auth.request.fetch(url + path, { method });
    assert.equal(response.status(), 403, path);
  }
  await click(login, login.getByRole('link', { name: 'Settings', exact: true }));
  await login.getByRole('checkbox', { name: 'Show Metrics', exact: true }).uncheck();
  await login.goto(url + '/dashboard');
  await login.getByText('Edge gateway', { exact: true }).first().waitFor();
  await login.getByRole('button', { name: 'Light', exact: true }).click();
  await login.screenshot({ path: join(output, 'dashboard-light.png') });
  await login.getByRole('button', { name: 'Dark', exact: true }).click();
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
  const recordingStarted = Date.now();
  const errors = [];
  const metricsSockets = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('websocket', (socket) => {
    const path = new URL(socket.url()).pathname;
    if (path.startsWith('/ws/metrics/')) metricsSockets.push(path);
  });
  await page.goto(url + '/dashboard');
  await page.getByText('Edge gateway', { exact: true }).first().waitFor();
  await page
    .locator('span.rounded-full')
    .filter({ hasText: /^\s*Online\s*$/ })
    .nth(2)
    .waitFor();
  assert.equal(
    await page
      .locator('span.rounded-full')
      .filter({ hasText: /^\s*Offline\s*$/ })
      .count(),
    0,
  );
  const trimStart = (Date.now() - recordingStarted) / 1000;
  await page.screenshot({ path: join(output, 'dashboard.png') });
  await hold(2600);

  await click(page, page.getByRole('link', { name: 'Servers', exact: true }));
  const host = page.getByRole('link', { name: 'Edge gateway', exact: true });
  for (const name of ['Edge gateway', 'Build host', 'Archive node']) {
    await page
      .getByRole('row')
      .filter({ hasText: name })
      .getByText(/^online$/i)
      .waitFor();
  }
  await hold(2000);
  await click(page, host);
  await click(page, page.getByRole('button', { name: 'Inventory', exact: true }));
  await page.getByRole('heading', { name: 'Observed inventory', exact: true }).waitFor();
  await page.getByText('notes-web', { exact: true }).first().waitFor();
  assert.equal(await page.getByRole('button', { name: 'Metrics', exact: true }).count(), 0);
  assert.deepEqual(metricsSockets, []);
  await hold(3400);

  await click(page, page.getByRole('link', { name: 'Explorer', exact: true }));
  await page.getByLabel('Explorer host', { exact: true }).selectOption('edge');
  await click(page, page.getByRole('button', { name: 'Graph', exact: true }));
  await page.getByRole('button', { name: 'Inspect notes-web', exact: true }).waitFor();
  const explorerAt = (Date.now() - recordingStarted) / 1000;
  await page.screenshot({ path: join(output, 'explorer.png') });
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
  const searchAt = (Date.now() - recordingStarted) / 1000;
  await page.screenshot({ path: join(output, 'search.png') });
  await hold(2900);
  await click(page, asset);
  const report = page.getByRole('region', { name: 'Asset report', exact: true });
  await click(page, report.getByRole('button', { name: 'Generate report', exact: true }));
  await click(page, report.getByText('View report text', { exact: true }));
  const reportText = report.getByText(/Latest collection: succeeded/);
  await reportText.scrollIntoViewIfNeeded();
  await hold(3300);
  await click(page, report.getByText('View report text', { exact: true }));
  await report.getByLabel('Summary', { exact: true }).fill('Public notes application');
  await report.getByLabel('Owner', { exact: true }).fill('Platform team');
  await report.getByLabel('Environment', { exact: true }).fill('Production');
  await report.getByRole('group', { name: 'Manual report details', exact: true }).scrollIntoViewIfNeeded();
  await hold(2400);
  const notes = report.getByLabel('Manual notes', { exact: true });
  await click(page, notes);
  await notes.fill(
    'Check /health and confirm queued jobs resume.\nAfter an upgrade, review worker health before opening traffic.',
  );
  await hold(1800);
  const savedNotes = page.waitForResponse(
    (response) => response.request().method() === 'PUT' && response.url().endsWith('/documentation'),
  );
  await click(page, report.getByRole('button', { name: 'Save notes', exact: true }));
  assert.equal((await savedNotes).status(), 200);
  const reportAt = (Date.now() - recordingStarted) / 1000;
  await report.screenshot({ path: join(output, 'report.png') });
  await hold(1600);
  await click(page, report.getByText('Note history', { exact: true }));
  await click(page, report.getByRole('button', { name: 'Compare revision 1', exact: true }));
  const changes = report.getByLabel('Note changes', { exact: true });
  await changes.scrollIntoViewIfNeeded();
  assert.match(await changes.textContent(), /Check \/health and confirm queued jobs resume/);
  assert.match(await changes.textContent(), /\+Owner: Platform team/);
  assert.deepEqual(errors, []);
  await hold(3600);

  await click(page, page.getByRole('link', { name: 'Settings', exact: true }));
  const tools = page.getByRole('region', { name: 'Tool availability', exact: true });
  await tools.scrollIntoViewIfNeeded();
  await hold(1900);
  for (const name of ['Ansible', 'Backups']) {
    await click(page, tools.getByLabel('Enable ' + name, { exact: true }));
    await hold(1700);
  }
  await page.getByRole('link', { name: 'Automation', exact: true }).waitFor();
  await page.getByRole('link', { name: 'Backups', exact: true }).waitFor();
  const toolsAt = (Date.now() - recordingStarted) / 1000;
  await page.screenshot({ path: join(output, 'tools.png') });
  await hold(2000);

  await click(page, page.getByRole('link', { name: 'Automation', exact: true }));
  const groups = page.getByLabel('Server group', { exact: true });
  const preview = page.getByRole('button', { name: 'Preview current targets', exact: true });
  await groups.selectOption('demo-fleet');
  await click(page, preview);
  const inventoryRows = page.getByRole('table').getByRole('row');
  await inventoryRows.filter({ hasText: 'archive' }).waitFor();
  assert.equal(await inventoryRows.count(), 4);
  await hold(2600);
  await groups.selectOption('demo-build');
  await click(page, preview);
  await inventoryRows.filter({ hasText: 'build' }).waitFor();
  assert.equal(await inventoryRows.count(), 2);
  await hold(2300);

  await click(page, page.getByRole('link', { name: 'Services', exact: true }));
  await page.getByText('Grafana', { exact: true }).waitFor();
  await page.getByText('Container registry', { exact: true }).waitFor();
  await hold(2300);

  await click(page, page.getByRole('link', { name: 'Backups', exact: true }));
  await page.getByLabel('Backup target', { exact: true }).selectOption('nexus');
  const workspace = page.getByRole('region', { name: 'Backup workspace', exact: true });
  await click(page, workspace.getByRole('button', { name: 'Set up a backup', exact: true }));
  await click(page, workspace.getByRole('button', { name: 'Detect backup sources', exact: true }));
  await workspace
    .getByRole('checkbox', { name: /Nexus database, matching key and recovery metadata/ })
    .check();
  await hold(1900);
  await click(page, workspace.getByRole('button', { name: 'Continue setup', exact: true }));
  await workspace.getByLabel('Repository location', { exact: true }).fill('/data/demo-recovery');
  await workspace
    .getByLabel('Repository password', { exact: true })
    .fill(randomBytes(24).toString('base64url'));
  await hold(1500);
  await click(page, workspace.getByRole('button', { name: 'Continue setup', exact: true }));
  await workspace.getByLabel('Backup timing', { exact: true }).selectOption('manual');
  await hold(1500);
  await click(page, workspace.getByRole('button', { name: 'Continue setup', exact: true }));
  await workspace.getByLabel('Backup name', { exact: true }).fill('Nexus recovery');
  await hold(2500);
  await click(page, workspace.getByRole('button', { name: 'Save backup policy', exact: true }));
  const savedPolicy = page.waitForResponse(
    (response) =>
      response.request().method() === 'POST' && response.url().endsWith('/api/backups/nexus/policies'),
  );
  await click(
    page,
    page
      .getByRole('alertdialog', { name: 'Save this backup policy?', exact: true })
      .getByRole('button', { name: 'Save backup policy', exact: true }),
  );
  assert.equal((await savedPolicy).status(), 201);
  const backupAt = (Date.now() - recordingStarted) / 1000;
  await page.screenshot({ path: join(output, 'backups.png') });
  await workspace.getByRole('heading', { name: 'Nexus recovery', exact: true }).waitFor();
  const policies = await (await context.request.get(url + '/api/backups/nexus/policies')).json();
  assert.equal(policies.length, 1);
  assert.equal(policies[0].enabled, false, 'Demo enabled a background backup');
  assert.deepEqual(await (await context.request.get(url + '/api/backups/nexus/runs')).json(), []);
  assert.deepEqual(errors, []);
  assert.deepEqual(metricsSockets, []);
  await hold(4200);

  const video = page.video();
  await context.close();
  const clip = await video.path();
  execFileSync('ffmpeg', [
    '-hide_banner',
    '-loglevel',
    'error',
    '-y',
    '-ss',
    String(trimStart),
    '-i',
    clip,
    '-filter_complex_threads',
    '1',
    '-filter_complex',
    '[0:v]fps=2,scale=960:-2:flags=lanczos,mpdecimate=max=3:hi=7200:lo=1750:frac=0.17,split[video][colors];' +
      '[colors]palettegen=max_colors=112:stats_mode=diff[palette];' +
      '[video][palette]paletteuse=dither=bayer:bayer_scale=3:diff_mode=rectangle',
    '-fps_mode',
    'vfr',
    '-loop',
    '0',
    '-final_delay',
    '75',
    join(output, 'navigation.gif'),
  ]);
  const samples = [
    [trimStart, 4],
    [explorerAt, 4],
    [searchAt, 4],
    [reportAt, 4],
    [toolsAt, 4],
    [backupAt, 4],
  ];
  const clips = samples
    .map(([start, duration], i) => `[0:v]trim=start=${start}:duration=${duration},setpts=PTS-STARTPTS[s${i}]`)
    .join(';');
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
    clips +
      ';' +
      samples.map((_, i) => `[s${i}]`).join('') +
      `concat=n=${samples.length}:v=1:a=0,fps=3,scale=960:-2:flags=lanczos,split[v][c];[c]palettegen=max_colors=112[p];[v][p]paletteuse=dither=bayer:bayer_scale=3`,
    '-loop',
    '0',
    join(output, 'quick-tour.gif'),
  ]);
  console.log('Demo capture passed: supplied Nexus logo, three online hosts and complete workflow tour.');
} catch (error) {
  const page = browser
    .contexts()
    .flatMap((context) => context.pages())
    .at(-1);
  if (page) {
    await page.screenshot({ path: join(output, 'failure.png'), fullPage: true });
    writeFileSync(join(output, 'failure.txt'), await page.locator('body').innerText());
  }
  throw error;
} finally {
  await browser.close();
  rmSync(temp, { recursive: true, force: true });
}
