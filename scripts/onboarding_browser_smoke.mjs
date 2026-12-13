import assert from 'node:assert/strict';
import { mkdirSync, readFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import { launchBrowser } from './browser_tools.mjs';
const url = process.env.NEXUS_LAB_URL;
const ssh = process.env.NEXUS_LAB_SSH_CONTAINER;
const address = process.env.NEXUS_LAB_SSH_ADDRESS;
if (!url?.startsWith('https://127.0.0.1:') || !/^nexus-onboarding-[a-f0-9]{12}$/.test(ssh || '') || !address)
  throw new Error('Owned disposable TLS/SSH fixtures required');
const browser = await launchBrowser();
let page;
const trace = [];
try {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, serviceWorkers: 'block' });
  await context.route('**/*', (route) =>
    new URL(route.request().url()).origin === url ? route.continue() : route.abort(),
  );
  page = await context.newPage();
  const record = (event) => {
    trace.push(event);
    if (trace.length > 30) trace.shift();
  };
  page.on('pageerror', (error) => record({ error: error.message }));
  page.on('response', (response) => {
    const path = new URL(response.url()).pathname;
    if (
      response.status() >= 400 ||
      path === '/api/features' ||
      path.startsWith('/api/settings/tools') ||
      path === '/api/vault/setup'
    )
      record({ status: response.status(), method: response.request().method(), path });
  });
  page.on('requestfailed', (request) => {
    const path = new URL(request.url()).pathname;
    if (
      path === '/api/auth/me' ||
      path === '/api/auth/mfa/status' ||
      path === '/api/features' ||
      path.startsWith('/api/settings/tools') ||
      path === '/api/vault/setup'
    )
      record({ failed: request.failure()?.errorText, method: request.method(), path });
  });
  page.on('framenavigated', (frame) => {
    if (frame === page.mainFrame()) record({ page: new URL(frame.url()).pathname });
  });
  async function capture(name) {
    const output = process.env.NEXUS_LAB_SCREENSHOT_DIR;
    if (!output) return;
    mkdirSync(output, { recursive: true });
    await page.screenshot({ path: join(output, name + '.png') });
  }
  try {
    await page.goto(url + '/login');
  } catch (error) {
    if (!String(error).includes('net::ERR_NETWORK_CHANGED')) throw error;
    await delay(250);
    await page.goto(url + '/login');
  }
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
  const mfaStatus = '**/api/auth/mfa/status';
  let interrupted = false;
  await page.route(mfaStatus, (route) => {
    if (new URL(page.url()).pathname === '/welcome' && !interrupted) {
      interrupted = true;
      return route.abort('failed');
    }
    return route.continue();
  });
  await page.getByRole('link', { name: 'Getting started', exact: true }).click();
  await page.getByRole('button', { name: 'Step 3 Choose tools' }).click();
  await page.unroute(mfaStatus);
  assert.equal(interrupted, true, 'Welcome did not recover from the interrupted MFA status read');
  const inventory = page.getByLabel('Enable Server inventory', { exact: true });
  await inventory.waitFor({ state: 'visible' });
  await page.waitForFunction(
    () => !document.querySelector('[aria-label="Enable Server inventory"]').disabled,
  );
  assert.equal(await inventory.isChecked(), false);
  const [inventoryResponse] = await Promise.all([
    page.waitForResponse(
      (response) =>
        response.url() === url + '/api/settings/tools/inventory' && response.request().method() === 'PUT',
    ),
    inventory.check(),
  ]);
  assert.equal(inventoryResponse.status(), 200, 'Could not save Inventory availability');
  assert.equal((await inventoryResponse.json()).tools.inventory, true);
  const features = await (await context.request.get(url + '/api/features')).json();
  assert.equal(features.inventory, true, 'Inventory availability was not persisted');
  await page.getByRole('link', { name: 'Explorer', exact: true }).waitFor();
  if (features.managedAnsible) {
    const ansible = page.getByLabel('Enable Ansible', { exact: true });
    await ansible.check();
    await page.getByText('Ready · 2.22.0', { exact: true }).waitFor();
    const archive = process.env.NEXUS_LAB_COLLECTION;
    if (archive) {
      const staged = await page.evaluate(
        async (data) => {
          const response = await fetch('/api/automation/ansible/collections', {
            method: 'POST',
            headers: { 'Content-Type': 'application/gzip' },
            body: new Uint8Array(data),
          });
          const result = await response.json();
          return { status: response.status, checksum: result.sha256, code: result.code };
        },
        [...readFileSync(archive)],
      );
      assert.equal(staged.status, 201, `Collection staging failed (${String(staged.code)})`);
      assert.equal(staged.checksum, basename(archive, '.tar.gz'));
    }
    await ansible.uncheck();
    await ansible.locator('..').getByText('Off', { exact: true }).waitFor();
    console.log('The installer-provisioned helper enabled and disabled Ansible from Settings.');
  }
  let vaultGrantBudgetAt = 0;
  if (features.managedVault) {
    await page.getByLabel('Enable Vault', { exact: true }).check();
    await page.getByRole('link', { name: 'Open Vault', exact: true }).click();
    const recover = page.getByRole('button', { name: 'Download recovery file', exact: true });
    await recover.waitFor({ timeout: 30_000 });
    const password = page.getByLabel('Current password', { exact: true });
    await password.fill(process.env.NEXUS_LAB_PASSWORD);
    await recover.and(page.locator(':enabled')).waitFor();
    const isSetup = (request) => request.url() === url + '/api/vault/setup' && request.method() === 'POST';
    const setupResponse = Promise.race([
      page.waitForResponse((response) => isSetup(response.request()), { timeout: 45_000 }),
      page.waitForEvent('requestfailed', { predicate: isSetup, timeout: 45_000 }).then((request) => {
        assert.fail(`Vault setup request failed (${request.failure()?.errorText})`);
      }),
    ]);
    const [file] = await Promise.all([
      page.waitForEvent('download', { timeout: 45_000 }),
      setupResponse.then(async (response) => {
        if (response.ok()) return;
        const code = (await response.json().catch(() => ({}))).code ?? 'upstream';
        assert.fail(`Vault setup returned ${response.status()} (${String(code)})`);
      }),
      password.press('Enter'),
    ]);
    assert.equal(file.suggestedFilename(), 'nexus-vault-recovery.json');
    const path = await file.path();
    await password.fill(process.env.NEXUS_LAB_PASSWORD);
    await page.getByRole('button', { name: 'I saved the recovery file', exact: true }).click();
    await page.getByRole('heading', { name: 'Vault is ready', exact: true }).waitFor({ timeout: 30_000 });
    vaultGrantBudgetAt = Date.now() + 61_000;
    await page.getByLabel('Secret key or directory', { exact: true }).fill('fixture/owner');
    await page.getByLabel('New secret JSON', { exact: true }).fill('{"marker":"disposable fixture"}');
    await page.getByRole('button', { name: 'Write secret version', exact: true }).click();
    await page.getByRole('button', { name: 'Write version', exact: true }).click();
    await page.getByText('Written version 1.', { exact: true }).waitFor();
    await page.getByText('Vault backup', { exact: true }).click();
    await password.fill(process.env.NEXUS_LAB_PASSWORD);
    const snapshotDownload = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Download snapshot', exact: true }).click();
    const snapshot = await snapshotDownload;
    assert.equal(snapshot.suggestedFilename(), 'nexus-vault.snap');
    const snapshotBytes = readFileSync(await snapshot.path());
    assert.ok(snapshotBytes.length > 100 && snapshotBytes.subarray(0, 3).equals(Buffer.from([31, 139, 8])));

    await page.goto(url + '/settings#tools');
    const vault = page.getByLabel('Enable Vault', { exact: true });
    const vaultLink = page.getByRole('link', { name: 'Open Vault', exact: true });
    await vaultLink.waitFor();
    async function changeVault() {
      const [response] = await Promise.all([
        page.waitForResponse(
          (response) =>
            response.url() === url + '/api/settings/tools/vault' && response.request().method() === 'PUT',
        ),
        vault.click(),
      ]);
      assert.equal(response.status(), 200, 'Vault Settings update failed');
    }
    await changeVault();
    await vaultLink.waitFor({ state: 'hidden' });
    await changeVault();
    await vaultLink.click();
    await page.getByLabel('Recovery file', { exact: true }).setInputFiles(path);
    await password.fill(process.env.NEXUS_LAB_PASSWORD);
    await page.getByRole('button', { name: 'Unseal Vault', exact: true }).click();
    await page.getByRole('heading', { name: 'Vault is ready', exact: true }).waitFor({ timeout: 30_000 });
    await page.getByLabel('Secret key or directory', { exact: true }).fill('fixture/owner');
    await page.getByRole('button', { name: 'Read version metadata', exact: true }).click();
    await page.waitForFunction(() => document.querySelector('input[type="number"]')?.value === '1');
    await page.getByText('Restore Vault', { exact: true }).click();
    await page.getByLabel('Vault snapshot file', { exact: true }).setInputFiles(await snapshot.path());
    await page.getByLabel('I saved the current snapshot', { exact: true }).check();
    await page.getByLabel('Restore password', { exact: true }).fill(process.env.NEXUS_LAB_PASSWORD);
    const [restoreResponse] = await Promise.all([
      page.waitForResponse(
        (response) => response.url() === url + '/api/vault/restore' && response.request().method() === 'POST',
      ),
      page.getByRole('button', { name: 'Restore snapshot', exact: true }).click(),
    ]);
    assert.equal(restoreResponse.status(), 200, 'Vault restore was not submitted');
    assert.equal((await restoreResponse.json()).state, 'submitted');
    await page.getByText('Vault accepted the snapshot.', { exact: false }).waitFor();
    console.log('Managed Vault setup, recovery download and owner unseal passed.');
    await page.goto(url + '/settings');
    await page.getByRole('link', { name: 'Getting started', exact: true }).click();
    await page.getByRole('button', { name: 'Step 3 Choose tools' }).click();
  }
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
  // Edit real files through the new server's verified SSH/SFTP connection.
  const fixtures = [
    ['nginx.conf', '!reverseproxy', 'nginx', 'proxy_pass http://127.0.0.1:3000;'],
    ['Caddyfile', '!reverseproxy', 'Caddy', 'header_up X-Real-IP {remote_host}'],
    ['example.py', '!function', 'Python', 'def function_name(args):'],
    ['Example.java', '!class', 'Java', 'public class Example {'],
  ];
  for (const [file] of fixtures)
    execFileSync('docker', ['exec', '-i', '-u', '1000', ssh, 'sh', '-c', 'cat > /srv/notes/' + file], {
      input: '',
      stdio: ['pipe', 'ignore', 'pipe'],
    });
  await page.getByRole('link', { name: 'First disposable server', exact: true }).click();
  await page.getByRole('button', { name: 'Code Editor', exact: true }).click();
  const editor = page.getByRole('region', { name: 'Code Editor', exact: true });
  let executionRequests = 0;
  page.on('request', (request) => {
    if (
      request.method() !== 'GET' &&
      /\/(?:compose\/(?:up|down)|operations|exec|terminal)(?:[/?]|$)/.test(new URL(request.url()).pathname)
    )
      executionRequests++;
  });
  async function insertSnippet(content, shortcut) {
    await content.press('Control+Space');
    await page.getByRole('option').filter({ hasText: shortcut }).first().waitFor();
    // CodeMirror ignores acceptance during a new menu's first 75 ms.
    await page.waitForTimeout(100);
    await content.press('Enter');
  }
  for (const [file, shortcut, language, expected] of fixtures) {
    await editor.getByLabel('Server file path', { exact: true }).fill('/srv/notes/' + file);
    await editor.getByRole('button', { name: 'Open', exact: true }).click();
    await editor.getByText('Editing /srv/notes/' + file + ' · ' + language, { exact: true }).waitFor();
    await editor.locator('[aria-busy="false"]').waitFor();
    const content = editor.getByRole('textbox', { name: 'File content', exact: true });
    await content.fill(shortcut);
    await insertSnippet(content, shortcut);
    await page.waitForFunction(
      (text) => document.querySelector('.cm-content')?.textContent.includes(text),
      expected,
    );
    if (file === 'nginx.conf' || file === 'Caddyfile' || file === 'example.py') {
      // Tab and Shift-Tab move between the snippet's selected fields.
      const selection = () => content.evaluate(() => window.getSelection()?.toString());
      const first = await selection();
      assert.ok(first);
      await content.press('Tab');
      assert.notEqual(await selection(), first);
      await content.press('Shift+Tab');
      assert.equal(await selection(), first);
    }
    await content.press('Control+z');
    assert.equal(await content.innerText(), shortcut, 'undo removes the whole snippet');
    await insertSnippet(content, shortcut);
    await editor.getByRole('button', { name: 'Save file', exact: true }).click();
    await page
      .getByRole('alertdialog', { name: 'Replace file?', exact: true })
      .getByRole('button', { name: 'Save file', exact: true })
      .click();
    await editor.getByText('File saved.', { exact: true }).waitFor();
    const saved = execFileSync('docker', ['exec', ssh, 'cat', '/srv/notes/' + file], { encoding: 'utf8' });
    assert.ok(saved.includes(expected));
    assert.doesNotMatch(saved, /#\{[0-9]|!reverseproxy|!function|!class/);
    assert.equal(await editor.getByRole('button', { name: 'up -d', exact: true }).count(), 0);
  }
  const lastContent = editor.getByRole('textbox', { name: 'File content', exact: true });
  await lastContent.fill('public class Example { int changed; }');
  execFileSync('docker', ['exec', '-i', '-u', '1000', ssh, 'sh', '-c', 'cat > /srv/notes/Example.java'], {
    input: '// changed outside Nexus\n',
    stdio: ['pipe', 'ignore', 'pipe'],
  });
  await editor.getByRole('button', { name: 'Save file', exact: true }).click();
  await page
    .getByRole('alertdialog', { name: 'Replace file?', exact: true })
    .getByRole('button', { name: 'Save file', exact: true })
    .click();
  await editor.getByRole('alert').filter({ hasText: 'remote file changed' }).waitFor();
  assert.equal(
    execFileSync('docker', ['exec', ssh, 'cat', '/srv/notes/Example.java'], { encoding: 'utf8' }),
    '// changed outside Nexus\n',
  );
  assert.equal(executionRequests, 0, 'editing files must never execute code, deploy or reload');
  await capture('code-editor');
  if (features.managedAnsible && vaultGrantBudgetAt) {
    // Vault setup and recovery use the credential limit. Wait for two slots to free up.
    await delay(Math.max(0, vaultGrantBudgetAt - Date.now()));
    await page.goto(url + '/settings#tools');
    await page.getByLabel('Enable Ansible', { exact: true }).check();
    await page.getByText('Ready · 2.22.0', { exact: true }).waitFor();
    await page.goto(url + '/automation');
    await page.getByPlaceholder('New project name', { exact: true }).fill('Vault fixture project');
    const [projectResponse] = await Promise.all([
      page.waitForResponse(
        (response) =>
          response.url() === url + '/api/automation/ansible/projects' &&
          response.request().method() === 'POST',
      ),
      page.getByRole('button', { name: 'Create project', exact: true }).click(),
    ]);
    assert.equal(projectResponse.status(), 201, 'Could not create the shared Ansible project');
    const project = await projectResponse.json();
    const grantsURL = url + '/api/automation/ansible/projects/' + project.id + '/vault-grants';
    const grantStatus = await context.request.get(grantsURL);
    assert.equal(grantStatus.status(), 200, 'Could not read the shared Vault grant list');
    assert.equal((await grantStatus.json()).canManage, true, 'Owner cannot manage shared Vault grants');
    const accessSummary = page.locator('summary').filter({ hasText: 'Project Vault access' });
    await accessSummary.click();
    const access = accessSummary.locator('..');
    await access.getByLabel('Secret path', { exact: true }).fill('fixture/owner');
    await access.getByLabel('Key', { exact: true }).fill('marker');
    await access.getByLabel('Current password', { exact: true }).fill(process.env.NEXUS_LAB_PASSWORD);
    const [granted] = await Promise.all([
      page.waitForResponse(
        (response) => response.url() === grantsURL && response.request().method() === 'POST',
      ),
      access.getByRole('button', { name: 'Grant access', exact: true }).click(),
    ]);
    assert.equal(granted.status(), 201, 'Could not grant shared Vault access');
    await access.getByText('fixture/owner · marker · v1', { exact: true }).waitFor();
    await access.getByRole('button', { name: 'Revoke', exact: true }).click();
    await access.getByLabel('Current password', { exact: true }).fill(process.env.NEXUS_LAB_PASSWORD);
    const [revoked] = await Promise.all([
      page.waitForResponse(
        (response) => response.url().startsWith(grantsURL + '/') && response.url().endsWith('/revoke'),
      ),
      access.getByRole('button', { name: 'Confirm revocation', exact: true }).click(),
    ]);
    assert.equal(revoked.status(), 204, 'Could not revoke shared Vault access');
    await access.getByText('fixture/owner · marker · v1', { exact: true }).waitFor({ state: 'hidden' });
    console.log('The owner granted and revoked one Vault field for a shared Ansible project.');
  }
  console.log(
    'Fresh onboarding passed: named-owner login over TLS, secure cookie, guide, Settings, real first-server creation/key/test, reload persistence and SFTP code editing/snippets/fields/undo without execution.',
  );
} catch (error) {
  console.error('Original onboarding error:', error);
  if (!page) throw error;
  console.error('Onboarding trace:', trace);
  console.error('Onboarding path:', new URL(page.url()).pathname);
  await Promise.allSettled([
    page
      .getByRole('button')
      .allTextContents()
      .then((buttons) => console.error('Buttons:', buttons)),
    page
      .locator('.cm-content')
      .allTextContents()
      .then((text) => console.error('Editor:', text)),
  ]);
  throw error;
} finally {
  await browser.close();
}
