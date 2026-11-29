import assert from 'node:assert/strict';
import { launchBrowser } from './browser_tools.mjs';

const url = process.env.NEXUS_LAB_URL;
const password = process.env.NEXUS_LAB_PASSWORD;
if (!url || new URL(url).hostname !== '127.0.0.1' || !password)
  throw new Error('Owned loopback fixture required');

const browser = await launchBrowser();
try {
  const context = await browser.newContext({ serviceWorkers: 'block' });
  const page = await context.newPage();
  const errors = [],
    mutations = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('request', (request) => {
    if (request.url().includes('/api/') && request.method() !== 'GET') mutations.push(request.url());
  });
  await page.goto(url + '/login');
  await page.getByLabel('Username', { exact: true }).fill('owner');
  await page.getByLabel('Password', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.waitForURL('**/dashboard');
  mutations.length = 0;
  await page.goto(url + '/explorer');
  await page.getByRole('heading', { name: 'Infrastructure Explorer', exact: true }).waitFor();
  const host = page.getByLabel('Explorer host', { exact: true });
  await host.selectOption('dev');
  await page.getByText('100 loaded resources · 0 loaded links', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Load more resources', exact: true }).click();
  await page.getByText('105 loaded resources · 1 loaded links', { exact: true }).waitFor();
  assert.equal(await host.locator('option[value="prod"]').count(), 1, 'host choices lost on selection');

  await page.getByRole('button', { name: 'Tree', exact: true }).click();
  const unsafeName = '<img src=x onerror="window.explorerXSS=true">';
  await page.getByRole('button', { name: unsafeName + ' · stale', exact: true }).click();
  const inspection = page.getByRole('region', { name: 'Resource inspection', exact: true });
  // A named section becomes a region in the accessibility tree.
  await inspection.getByRole('heading', { name: unsafeName, exact: true }).waitFor();
  await inspection.getByRole('button', { name: /observed-dependency/ }).click();
  await inspection.getByText(/observed by services/).waitFor();
  await inspection.getByRole('button', { name: 'Close inspection', exact: true }).click();

  await page.getByRole('button', { name: 'Graph', exact: true }).click();
  const node = page.getByRole('button', { name: 'Inspect ' + unsafeName, exact: true });
  await node.focus();
  await page.keyboard.press('Enter');
  await inspection.getByRole('heading', { name: unsafeName, exact: true }).waitFor();
  await page.getByRole('button', { name: 'Next graph page', exact: true }).click();
  await page.getByText('Page 2 of 2', { exact: true }).waitFor();
  assert.equal(
    await page.locator('svg[aria-label="Observed resource relationships"] g[role="button"]').count(),
    25,
  );
  await page.getByLabel('Topology zoom', { exact: true }).fill('150');
  await page.setViewportSize({ width: 390, height: 844 });
  const lastNode = page.getByRole('button', { name: 'Inspect demo-104.service', exact: true });
  await lastNode.focus();
  await page.keyboard.press('Space');
  await inspection.getByRole('heading', { name: 'demo-104.service', exact: true }).waitFor();
  await page.getByLabel('Explorer state', { exact: true }).selectOption('stale');
  assert.equal(await page.getByRole('button', { name: 'Next graph page', exact: true }).count(), 0);
  assert.equal(await page.evaluate(() => !!window.explorerXSS), false);
  assert.equal(await page.locator('img[src="x"]').count(), 0);
  await page.getByLabel('Explorer state', { exact: true }).selectOption('all');
  await page
    .getByRole('region', { name: 'Collection evidence', exact: true })
    .getByText(/Fixture dev · partial/)
    .click();
  await page.getByText('nginx · unavailable ·', { exact: false }).waitFor();
  assert.deepEqual(mutations, [], 'Explorer performed a mutation');
  assert.deepEqual(errors, []);
  await page.goto(url + '/search');
  await page.getByRole('heading', { name: 'Infrastructure search', exact: true }).waitFor();
  const search = page.getByLabel('Search inventory', { exact: true });
  await search.fill('demo');
  await search.press('Enter');
  await page.getByText('25 loaded resource matches · 0 loaded host matches', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Continue searching', exact: true }).click();
  await page.getByText('50 loaded resource matches · 0 loaded host matches', { exact: true }).waitFor();
  await search.fill('img');
  await search.press('Enter');
  const result = page.getByRole('region', { name: 'Matching observed resources', exact: true });
  await result.getByRole('button', { name: unsafeName, exact: true }).focus();
  await page.keyboard.press('Enter');
  await page
    .getByRole('region', { name: 'Search resource inspection', exact: true })
    .getByRole('heading', { name: unsafeName, exact: true })
    .waitFor();
  await result.getByText(/demo-104.service · observed-dependency/).waitFor();
  assert.equal(await page.evaluate(() => !!window.explorerXSS), false);
  assert.equal(await page.locator('img[src="x"]').count(), 0);
  await search.fill('127.0.0.0/8');
  await search.press('Enter');
  await page
    .getByRole('region', { name: 'Matching registered hosts', exact: true })
    .getByRole('link', { name: 'Fixture dev', exact: true })
    .waitFor();
  await search.fill('no-such-observation');
  await search.press('Enter');
  await page.getByText('No matches in the checked inventory.', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Continue searching', exact: true }).count(), 0);
  assert.deepEqual(mutations, [], 'Search performed a mutation');
  assert.deepEqual(errors, []);
  console.log(
    'Search browser passed: real API paging, CIDR hosts, related resources, keyboard/mobile inspection and escaped labels.',
  );
  console.log(
    'Explorer browser passed: real API paging, table/tree/graph, keyboard/mobile inspection, stale/partial evidence and escaped labels.',
  );
  await context.close();
} finally {
  await browser.close();
}
