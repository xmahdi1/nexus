import assert from 'node:assert/strict';
import { launchBrowser } from './browser_tools.mjs';

const url = process.env.NEXUS_LAB_URL,
  password = process.env.NEXUS_LAB_PASSWORD;
if (!url || new URL(url).hostname !== '127.0.0.1' || !password)
  throw new Error('Owned loopback fixture required');
const browser = await launchBrowser();
try {
  const context = await browser.newContext({ serviceWorkers: 'block' });
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  await page.goto(url + '/login');
  await page.getByLabel('Username', { exact: true }).fill('owner');
  await page.getByLabel('Password', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.waitForURL('**/dashboard');
  let releaseSettings;
  const settingsGate = new Promise((resolve) => (releaseSettings = resolve));
  const holdSettings = async (route) => {
    await settingsGate;
    await route.continue();
  };
  await page.route('**/api/settings/tools', holdSettings);
  await page.goto(url + '/settings');
  const availability = page.getByRole('region', { name: 'Tool availability', exact: true });
  const ansible = availability.getByLabel('Enable Ansible', { exact: true });
  await ansible.waitFor();
  assert.equal(await ansible.isDisabled(), true, 'Initial settings response must still be held');
  assert.equal(await ansible.isChecked(), false, 'Loading controls have no settings value yet');
  const ready = async (name) => {
    await page.waitForFunction((label) => {
      const checkbox = document.querySelector(`input[aria-label="${label}"]`);
      return checkbox && !checkbox.disabled;
    }, 'Enable ' + name);
  };
  const set = async (name, enabled, key) => {
    const checkbox = availability.getByLabel('Enable ' + name, { exact: true });
    await ready(name);
    assert.notEqual(await checkbox.isChecked(), enabled, 'Fixture must exercise a settings change');
    const response = page.waitForResponse(
      (response) =>
        response.url().endsWith('/api/settings/tools/' + key) && response.request().method() === 'PUT',
    );
    await checkbox.setChecked(enabled);
    assert.equal((await response).status(), 200);
    assert.equal(await checkbox.isChecked(), enabled);
  };
  const disableAnsible = set('Ansible', false, 'ansible');
  releaseSettings();
  await disableAnsible;
  await page.unroute('**/api/settings/tools', holdSettings);
  assert.equal((await context.request.get(url + '/api/automation/ansible/groups')).status(), 404);
  let flags = await (await context.request.get(url + '/api/features')).json();
  assert.equal(flags.ansible, false);
  assert.equal(flags.github, true, 'Ansible visibility disabled GitHub');
  await set('Ansible', true, 'ansible');
  assert.equal((await context.request.get(url + '/api/automation/ansible/groups')).status(), 200);
  await page.getByLabel('Show Server inventory', { exact: true }).uncheck();
  assert.equal(await page.getByRole('link', { name: 'Explorer', exact: true }).count(), 0);
  await set('Server inventory', false, 'inventory');
  assert.equal((await context.request.get(url + '/api/inventory/explorer')).status(), 404);
  await set('Server inventory', true, 'inventory');
  await page.getByRole('link', { name: 'Explorer', exact: true }).waitFor();
  assert.equal(await page.getByLabel('Show Server inventory', { exact: true }).isChecked(), true);
  await page.reload();
  await availability.getByLabel('Enable Server inventory', { exact: true }).waitFor();
  await page.waitForFunction(
    () => document.querySelector('input[aria-label="Enable Server inventory"]')?.checked === true,
  );
  assert.equal(await availability.getByLabel('Enable Server inventory', { exact: true }).isChecked(), true);
  flags = await (await context.request.get(url + '/api/features')).json();
  assert.equal(flags.ansible, true);
  assert.equal(flags.inventory, true);
  assert.equal(flags.operationSupervision, true);
  await page.setViewportSize({ width: 390, height: 844 });
  await ready('Backups');
  await availability.getByLabel('Enable Backups', { exact: true }).focus();
  const mobileSave = page.waitForResponse(
    (response) =>
      response.url().endsWith('/api/settings/tools/backups') && response.request().method() === 'PUT',
  );
  await page.keyboard.press('Space');
  await mobileSave;
  assert.equal((await (await context.request.get(url + '/api/features')).json()).backups, false);
  assert.deepEqual(errors, []);
  console.log(
    'Tool Settings browser passed: live independent activation, immediate navigation, persistence, personal visibility and keyboard/mobile controls.',
  );
} finally {
  await browser.close();
}
