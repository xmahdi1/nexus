import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { launchBrowser } from './browser_tools.mjs';
const url = process.env.NEXUS_LAB_URL;
const ssh = process.env.NEXUS_LAB_SSH_CONTAINER;
const address = process.env.NEXUS_LAB_SSH_ADDRESS;
if (!url?.startsWith('https://127.0.0.1:') || !/^nexus-onboarding-[a-f0-9]{12}$/.test(ssh || '') || !address)
  throw new Error('Owned disposable TLS/SSH fixtures required');
const browser = await launchBrowser();
try {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, serviceWorkers: 'block' });
  await context.route('**/*', (route) =>
    new URL(route.request().url()).origin === url ? route.continue() : route.abort(),
  );
  const page = await context.newPage();
  async function capture(name) {
    const output = process.env.NEXUS_LAB_SCREENSHOT_DIR;
    if (!output) return;
    mkdirSync(output, { recursive: true });
    await page.screenshot({ path: join(output, name + '.png') });
  }
  await page.goto(url + '/login');
  await page.getByLabel('Username', { exact: true }).fill('owner');
  await page.getByLabel('Password', { exact: true }).fill(process.env.NEXUS_LAB_PASSWORD);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.waitForURL('**/welcome');
  assert.equal(
    (await context.cookies()).some(
      (cookie) => cookie.name === 'nexus_session' && cookie.secure && cookie.httpOnly,
    ),
    true,
  );
  await page.getByRole('heading', { name: 'Your administrator account', exact: true }).waitFor();
  await capture('welcome');
  await page.getByRole('button', { name: 'Continue', exact: true }).click();
  await Promise.all([
    page.waitForFunction(() => location.pathname === '/settings' && location.hash === '#security'),
    page.getByRole('link', { name: 'Open security settings', exact: true }).click(),
  ]);
  await page.waitForFunction(() => {
    const section = document.getElementById('security');
    const workspace = section?.closest('main');
    if (!section || !workspace) return false;
    const top = section.getBoundingClientRect().top;
    const bounds = workspace.getBoundingClientRect();
    return top >= bounds.top && top < bounds.bottom;
  });
  await page.getByRole('link', { name: 'Getting started', exact: true }).click();
  await page.getByRole('button', { name: 'Step 3 Choose tools' }).click();
  const inventory = page.getByLabel('Enable Server inventory', { exact: true });
  await inventory.waitFor({ state: 'visible' });
  await page.waitForFunction(
    () => !document.querySelector('[aria-label="Enable Server inventory"]').disabled,
  );
  assert.equal(await inventory.isChecked(), false);
  await inventory.check();
  await page.getByRole('link', { name: 'Explorer', exact: true }).waitFor();
  await capture('welcome-tools');
  await page.getByRole('button', { name: 'Continue', exact: true }).click();
  await page.getByRole('link', { name: 'Open Servers', exact: true }).click();
  await page.getByRole('button', { name: 'Add Server', exact: true }).click();
  await page.getByLabel('Display Name', { exact: true }).fill('First disposable server');
  await page.getByLabel('Host / IP', { exact: true }).fill(address);
  await page.getByLabel('Port', { exact: true }).fill('2222');
  await page.getByLabel('SSH Username', { exact: true }).fill('fixture');
  const generated = page.waitForResponse(
    (response) => response.url().endsWith('/api/keys/generate') && response.request().method() === 'POST',
  );
  await page.getByRole('button', { name: 'Generate Key Pair', exact: true }).click();
  const publicKey = (await (await generated).json()).publicKey;
  execFileSync('docker', ['exec', '-i', ssh, 'sh', '-c', 'cat > /run/nexus-demo/authorized_keys'], {
    input: publicKey + '\n',
    stdio: ['pipe', 'ignore', 'pipe'],
  });
  await page.getByRole('button', { name: 'Save Server', exact: true }).click();
  const row = page.getByRole('row').filter({ hasText: 'First disposable server' });
  await row.waitFor();
  const test = page.waitForResponse((response) => /\/api\/servers\/[^/]+\/test$/.test(response.url()));
  await row.getByRole('button', { name: 'Test connection to First disposable server', exact: true }).click();
  assert.equal((await (await test).json()).ok, true);
  await capture('first-server');
  await page.reload();
  await page.getByRole('link', { name: 'First disposable server', exact: true }).waitFor();
  const response = await context.request.get(url + '/api/servers');
  assert.equal((await response.json()).length, 1);
  console.log(
    'Fresh onboarding passed: named-owner login over TLS, secure cookie, guide, Settings, real first-server creation/key/test and reload persistence.',
  );
} finally {
  await browser.close();
}
