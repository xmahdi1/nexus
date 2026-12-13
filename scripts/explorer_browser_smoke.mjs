import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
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
    mutations = [],
    viewResponses = [];
  page.on('response', (response) => {
    if (new URL(response.url()).pathname === '/api/inventory/explorer/views')
      viewResponses.push(response.status());
  });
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
  await inspection.getByText('Infrastructure map', { exact: true }).click();
  await inspection.getByLabel('Include cross-host address matches', { exact: true }).check();
  await inspection.getByLabel('Include Proxmox guest matches', { exact: true }).check();
  const mapResponse = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return url.pathname.endsWith('/map') && url.searchParams.get('proxmox') === 'true';
  });
  await inspection.getByRole('button', { name: 'Build map', exact: true }).click();
  assert.ok((await mapResponse).ok());
  await inspection.getByText('2 resources · 1 connection', { exact: true }).waitFor();
  const mapDownload = page.waitForEvent('download');
  await inspection.getByRole('button', { name: 'Download report', exact: true }).click();
  const mapFile = await mapDownload;
  assert.equal(mapFile.suggestedFilename(), 'infrastructure-map.md');
  const mapText = await readFile(await mapFile.path(), 'utf8');
  assert.match(mapText, /observed-dependency/);
  assert.ok(mapText.includes('\\<img src=x'), 'map report must escape observed markup');
  assert.doesNotMatch(mapText, /(?<!\\)<img src=x/);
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
  const focus = page.getByLabel('Focus graph by resource type', { exact: true });
  await focus.selectOption({ label: 'service (105 loaded)' });
  await page.getByText('Page 1 of 2', { exact: true }).waitFor();
  assert.equal(
    await page.locator('svg[aria-label="Observed resource relationships"] g[role="button"]').count(),
    60,
  );
  await page.getByRole('button', { name: 'Next graph page', exact: true }).click();
  await inspection.getByRole('button', { name: 'Close inspection', exact: true }).click();
  await lastNode.focus();
  await page.keyboard.press('Space');
  await inspection.getByRole('heading', { name: 'demo-104.service', exact: true }).waitFor();
  await page.getByLabel('Explorer state', { exact: true }).selectOption('stale');
  assert.equal(await page.getByRole('button', { name: 'Next graph page', exact: true }).count(), 0);
  assert.equal(await focus.count(), 0, 'type focus should reset when the state filter changes');
  assert.equal(await page.evaluate(() => !!window.explorerXSS), false);
  assert.equal(await page.locator('img[src="x"]').count(), 0);
  await page.getByLabel('Explorer state', { exact: true }).selectOption('all');
  await page
    .getByRole('region', { name: 'Collection evidence', exact: true })
    .getByText(/Fixture dev · partial/)
    .click();
  await page.getByText('nginx · unavailable ·', { exact: false }).waitFor();
  assert.deepEqual(mutations, [], 'Explorer performed a mutation');
  await page.getByRole('button', { name: 'Table', exact: true }).click();
  await page.getByRole('button', { name: unsafeName, exact: true }).click();
  const report = inspection.getByRole('region', { name: 'Asset report', exact: true });
  await report.getByRole('button', { name: 'Generate report', exact: true }).click();
  const notes = report.getByRole('textbox', { name: 'Manual notes', exact: true });
  const runbook = 'Verify the application after a restart.';
  const summary = '<img src=x onerror=window.explorerXSS=true>';
  await report.getByLabel('Summary', { exact: true }).fill(summary);
  await report.getByLabel('Purpose', { exact: true }).fill('Keep internal notes available.');
  await report.getByLabel('Owner', { exact: true }).fill('Platform team');
  await report.getByLabel('Environment', { exact: true }).fill('staging');
  await report.getByLabel('Tags', { exact: true }).fill('notes, internal');
  const moreSections = report.getByText('More report sections', { exact: true });
  const knownIssues = report.getByLabel('Known issues', { exact: true });
  await moreSections.click();
  await knownIssues.fill('First restart takes two minutes.');
  await notes.fill(runbook);
  await report.getByRole('button', { name: 'Save notes', exact: true }).click();
  const refresh = report.getByRole('button', { name: 'Refresh report', exact: true });
  await refresh.click();
  await report.getByText('View report text', { exact: true }).click();
  await report.getByText(runbook, { exact: false }).waitFor();
  for (const [label, extension] of [
    ['Markdown', 'md'],
    ['JSON', 'json'],
  ]) {
    const pending = page.waitForEvent('download');
    await report.getByRole('button', { name: 'Download ' + label, exact: true }).click();
    const download = await pending;
    assert.equal(download.suggestedFilename(), 'nexus-asset-000000000000.' + extension);
    const contents = await readFile(await download.path(), 'utf8');
    assert.ok(contents.includes(runbook), 'report export lost the saved notes');
    assert.ok(contents.includes('demo-104.service'), 'report export lost the observed dependency');
    assert.ok(
      contents.includes('Platform team') && contents.includes('staging'),
      'report export lost manual labels',
    );
    if (extension === 'json') {
      assert.equal(JSON.parse(contents).manual.metadata.summary, summary);
      assert.equal(JSON.parse(contents).manual.sections.knownIssues, 'First restart takes two minutes.');
    } else {
      assert.ok(contents.includes('Summary: \\<img'), 'manual labels were not escaped in Markdown');
      assert.ok(contents.includes('## Known issues\n\n    First restart takes two minutes.'));
    }
  }
  await page.getByRole('button', { name: 'demo-001.service', exact: true }).click();
  await report.getByRole('button', { name: 'Generate report', exact: true }).click();
  assert.equal(await notes.inputValue(), '', 'manual notes carried into another asset');
  assert.equal(
    await report.getByLabel('Owner', { exact: true }).inputValue(),
    '',
    'manual labels carried into another asset',
  );
  assert.equal(mutations.length, 1, 'report caused an unexpected mutation');
  assert.ok(mutations[0].endsWith('/resources/' + '1'.padStart(64, '0') + '/documentation'));
  await page.getByRole('button', { name: unsafeName, exact: true }).click();
  await report.getByRole('button', { name: 'Generate report', exact: true }).click();
  const nextRunbook = 'Verify the service health after a restart.';
  await report.getByLabel('Owner', { exact: true }).fill('Operations team');
  await moreSections.click();
  assert.equal(await knownIssues.inputValue(), 'First restart takes two minutes.');
  await knownIssues.fill('Restart takes one minute after the update.');
  await notes.fill(nextRunbook);
  await report.getByRole('button', { name: 'Save notes', exact: true }).click();
  await refresh.waitFor();
  const draft = 'Unsaved draft should stay out of the comparison.';
  await notes.fill(draft);
  await report.getByLabel('Owner', { exact: true }).fill('Unsaved owner');
  await report.getByText('Note history', { exact: true }).click();
  await report.getByRole('button', { name: 'Compare revision 1', exact: true }).click();
  const changes = report.getByLabel('Note changes', { exact: true });
  await changes.waitFor();
  const diff = await changes.textContent();
  assert.ok(diff.includes('-' + runbook) && diff.includes('+' + nextRunbook));
  assert.ok(!diff.includes(draft));
  assert.ok(diff.includes('-Owner: Platform team') && diff.includes('+Owner: Operations team'));
  assert.ok(
    diff.includes('-First restart takes two minutes.') &&
      diff.includes('+Restart takes one minute after the update.'),
  );
  assert.ok(!diff.includes('Unsaved owner'));
  assert.equal(await notes.inputValue(), draft);
  assert.equal(mutations.length, 2, 'reading history should not create a revision');
  mutations.length = 0;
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
  const searchReport = page
    .getByRole('region', { name: 'Search resource inspection', exact: true })
    .getByRole('region', { name: 'Asset report', exact: true });
  await searchReport.getByRole('button', { name: 'Generate report', exact: true }).click();
  assert.equal(
    await searchReport.getByRole('textbox', { name: 'Manual notes', exact: true }).inputValue(),
    nextRunbook,
  );
  assert.equal(await searchReport.getByLabel('Owner', { exact: true }).inputValue(), 'Operations team');
  assert.equal(await page.evaluate(() => !!window.explorerXSS), false);
  assert.equal(await page.locator('img[src="x"]').count(), 0);
  await search.fill('127.0.0.0/8');
  await search.press('Enter');
  await page
    .getByRole('region', { name: 'Matching registered hosts', exact: true })
    .getByRole('link', { name: 'Fixture dev', exact: true })
    .waitFor();
  await search.fill('fixture/repository');
  await search.press('Enter');
  const repositories = page.getByRole('region', { name: 'Matching configured repositories', exact: true });
  const repositoryLink = repositories.getByRole('link', { name: 'fixture/repository', exact: true });
  await repositoryLink.waitFor();
  assert.equal(await repositoryLink.getAttribute('href'), 'https://github.com/fixture/repository');
  await repositories.getByText('Recorded Ansible imports', { exact: true }).click();
  await repositories
    .getByText('Repository import <img src=x onerror="window.explorerXSS=true">', { exact: false })
    .waitFor();
  await repositories.getByText('c'.repeat(12), { exact: false }).waitFor();
  assert.equal(await page.evaluate(() => !!window.explorerXSS), false);
  assert.equal(await page.locator('img[src="x"]').count(), 0);
  await search.fill('no-such-observation');
  await search.press('Enter');
  await page.getByText('No matches in the checked inventory.', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Continue searching', exact: true }).count(), 0);
  assert.deepEqual(mutations, [], 'Search performed a mutation');
  await search.fill('demo');
  await page.getByText('Saved searches', { exact: true }).click();
  await page.getByLabel('Search name', { exact: true }).fill('Lab services');
  await page.getByRole('button', { name: 'Save search', exact: true }).click();
  const savedSearch = page.getByLabel('Saved search', { exact: true });
  const savedOption = savedSearch.getByRole('option', {
    name: 'Lab services',
    exact: true,
    includeHidden: true,
  });
  await savedOption.waitFor({ state: 'attached' });
  await page.reload();
  await page.getByText('Saved searches', { exact: true }).click();
  await savedSearch.selectOption({ label: 'Lab services' });
  await page.getByRole('button', { name: 'Run saved search', exact: true }).click();
  await page.getByText('25 loaded resource matches · 0 loaded host matches', { exact: true }).waitFor();
  assert.equal(await search.inputValue(), 'demo');
  await page.getByRole('button', { name: 'Remove saved search', exact: true }).click();
  await savedOption.waitFor({ state: 'detached' });
  assert.equal(mutations.length, 2, 'saving and removing a search should be the only mutations');
  mutations.length = 0;
  await page.goto(url + '/explorer');
  await page.getByRole('button', { name: 'Graph', exact: true }).click();
  const grouping = page.getByLabel('Group hosts by', { exact: true });
  await grouping.selectOption('environment');
  await page.getByRole('heading', { name: 'Environment unavailable', exact: true }).waitFor();
  const layer = page.getByLabel('Explorer layer', { exact: true });
  await layer.selectOption('applications');
  await page.getByText('Saved Explorer views', { exact: true }).click();
  await page.getByLabel('View name', { exact: true }).fill('Environment overview');
  try {
    await page.getByRole('button', { name: 'Save current view', exact: true }).click();
  } catch (cause) {
    console.error(
      JSON.stringify({
        viewResponses,
        viewName: await page.getByLabel('View name', { exact: true }).inputValue(),
        alerts: await page.getByRole('alert').allTextContents(),
        errors,
      }),
    );
    throw cause;
  }
  const savedViews = page.getByLabel('Saved view', { exact: true });
  await savedViews
    .getByRole('option', { name: 'Environment overview', exact: true, includeHidden: true })
    .waitFor({ state: 'attached' });
  await page.reload();
  await page.getByText('Saved Explorer views', { exact: true }).click();
  await savedViews.selectOption({ label: 'Environment overview' });
  await page.getByRole('button', { name: 'Open view', exact: true }).click();
  assert.equal(await grouping.inputValue(), 'environment');
  assert.equal(await layer.inputValue(), 'applications');
  await layer.selectOption('all');
  await page.getByRole('button', { name: 'Remove view', exact: true }).click();
  await savedViews
    .getByRole('option', { name: 'Environment overview', exact: true, includeHidden: true })
    .waitFor({ state: 'detached' });
  assert.equal(mutations.length, 2, 'saved views made unexpected mutations');
  await page.getByRole('button', { name: 'Table', exact: true }).click();
  await host.selectOption('dev');
  await page.getByRole('button', { name: unsafeName, exact: true }).click();
  const annotations = inspection.getByRole('region', { name: 'Resource annotations', exact: true });
  await annotations.getByRole('button', { name: 'Pin for me', exact: true }).click();
  await annotations.getByRole('button', { name: 'Unpin for me', exact: true }).waitFor();
  const alias = '<svg onload="window.explorerXSS=true">';
  await annotations.getByLabel('Shared display label', { exact: true }).fill(alias);
  await annotations.getByRole('button', { name: 'Save label', exact: true }).click();
  await inspection.getByRole('heading', { name: alias, exact: true }).waitFor();
  await inspection.getByText('Observed name: ' + unsafeName, { exact: true }).waitFor();
  await page.getByLabel('My pinned resources', { exact: true }).check();
  await page.getByText('1 loaded resources · 0 loaded links', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Tree', exact: true }).click();
  await page.getByRole('button', { name: alias + ' · stale', exact: true }).click();
  await inspection.getByRole('heading', { name: alias, exact: true }).waitFor();
  await page.getByRole('button', { name: 'Graph', exact: true }).click();
  await page.getByRole('button', { name: 'Inspect ' + alias, exact: true }).focus();
  await page.keyboard.press('Enter');
  await inspection.getByRole('heading', { name: alias, exact: true }).waitFor();
  assert.equal(await page.evaluate(() => !!window.explorerXSS), false);
  assert.equal(await page.locator('img[src="x"]').count(), 0);
  await page.getByLabel('View name', { exact: true }).fill('Pinned resources');
  await page.getByRole('button', { name: 'Save current view', exact: true }).click();
  await savedViews
    .getByRole('option', { name: 'Pinned resources', exact: true, includeHidden: true })
    .waitFor({ state: 'attached' });
  await page.reload();
  await page.getByText('Saved Explorer views', { exact: true }).click();
  await savedViews.selectOption({ label: 'Pinned resources' });
  await page.getByRole('button', { name: 'Open view', exact: true }).click();
  assert.equal(await page.getByLabel('My pinned resources', { exact: true }).isChecked(), true);
  await page.getByRole('button', { name: 'Inspect ' + alias, exact: true }).click();
  await annotations.getByRole('button', { name: 'Unpin for me', exact: true }).click();
  await page.getByText('0 loaded resources · 0 loaded links', { exact: true }).waitFor();
  await page.getByLabel('My pinned resources', { exact: true }).uncheck();
  await page.getByRole('button', { name: 'Table', exact: true }).click();
  await page.getByRole('button', { name: alias, exact: true }).click();
  await annotations.getByLabel('Shared display label', { exact: true }).fill('');
  await annotations.getByRole('button', { name: 'Save label', exact: true }).click();
  await inspection.getByRole('heading', { name: unsafeName, exact: true }).waitFor();
  console.log(
    'Annotations browser passed: private pin, shared label, observed name, table/tree/graph, saved pinned filter and escaped markup.',
  );
  await host.selectOption('dev');
  await page.getByRole('button', { name: unsafeName, exact: true }).click();
  const searchableLabel = 'Search label <svg onload="window.explorerXSS=true">';
  await annotations.getByLabel('Shared display label', { exact: true }).fill(searchableLabel);
  await annotations.getByRole('button', { name: 'Save label', exact: true }).click();
  await inspection.getByRole('heading', { name: searchableLabel, exact: true }).waitFor();
  await page.goto(url + '/search');
  await search.fill('Search label');
  await search.press('Enter');
  await result.getByText('Shared label: ' + searchableLabel, { exact: true }).waitFor();
  await result.getByText(/Matched shared label/).waitFor();
  await result.getByRole('button', { name: unsafeName, exact: true }).waitFor();
  assert.equal(await page.evaluate(() => !!window.explorerXSS), false);
  await search.fill('internal');
  await search.press('Enter');
  await result.getByText('Report tags: notes, internal', { exact: true }).waitFor();
  await result.getByText(/Matched report tag/).waitFor();
  assert.equal(await page.locator('svg[onload]').count(), 0);
  await page.goto(url + '/explorer');
  await host.selectOption('dev');
  await page.getByRole('button', { name: searchableLabel, exact: true }).click();
  await annotations.getByLabel('Shared display label', { exact: true }).fill('');
  await annotations.getByRole('button', { name: 'Save label', exact: true }).click();
  await inspection.getByRole('heading', { name: unsafeName, exact: true }).waitFor();
  assert.deepEqual(errors, []);
  console.log(
    'Label search browser passed: live shared labels, current report tags, distinct match fields, observed names and escaped markup.',
  );
  mutations.length = 0;
  await host.selectOption('prod');
  await page.getByRole('button', { name: 'fixture-data', exact: true }).click();
  const impact = inspection.getByRole('region', { name: 'Impact preview', exact: true });
  await impact.getByRole('button', { name: 'Load impact preview', exact: true }).click();
  const dependents = impact.getByRole('list', { name: 'Direct dependents', exact: true });
  await dependents.getByRole('heading', { name: 'fixture-database', exact: true }).waitFor();
  await impact.getByText('Resource fresh · relationship stale', { exact: true }).waitFor();
  await impact
    .getByText('Some relevant collectors have missing or unsuccessful results.', { exact: true })
    .waitFor();
  await impact.getByText('Collection run impact-previous · succeeded · ok', { exact: true }).waitFor();
  assert.equal(await dependents.getByRole('listitem').count(), 1);
  await page.getByRole('button', { name: 'fixture-database', exact: true }).click();
  assert.equal(
    await impact.getByRole('heading', { name: 'fixture-database', exact: true }).count(),
    0,
    'preview carried into a new resource',
  );
  await impact.getByRole('button', { name: 'Load impact preview', exact: true }).click();
  await impact
    .getByText(
      'No supported direct dependents were found in this window. This does not establish that changing this resource is safe.',
      { exact: true },
    )
    .waitFor();
  await page.getByLabel('Explorer layer', { exact: true }).selectOption('network');
  const gatewayName = '192.0.2.1 via eth0 (IPv4 route)';
  await page.getByRole('button', { name: gatewayName, exact: true }).click();
  await inspection.getByRole('heading', { name: gatewayName, exact: true }).waitFor();
  await inspection.getByText(/"routeFamily": 4/).waitFor();
  await impact.getByRole('button', { name: 'Load impact preview', exact: true }).click();
  await impact.getByRole('heading', { name: '0.0.0.0/0', exact: true }).waitFor();
  await page.getByRole('button', { name: 'Graph', exact: true }).click();
  await page.getByRole('button', { name: 'Inspect ' + gatewayName, exact: true }).focus();
  await page.keyboard.press('Enter');
  await inspection.getByRole('heading', { name: gatewayName, exact: true }).waitFor();
  await page.getByRole('button', { name: 'Table', exact: true }).click();
  await page.getByLabel('Explorer layer', { exact: true }).selectOption('proxy');
  const upstreamName = 'nginx upstream http://backend.example.test:8080';
  const routeName = 'app.example.test:443/';
  const upstreamEvidence = 'Configured proxy destination; backend identity and reachability are unverified.';
  await page.getByRole('button', { name: upstreamName, exact: true }).click();
  await inspection.getByRole('heading', { name: upstreamName, exact: true }).waitFor();
  await impact.getByRole('button', { name: 'Load impact preview', exact: true }).click();
  await impact.getByRole('heading', { name: routeName, exact: true }).waitFor();
  await impact.getByText(upstreamEvidence, { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Graph', exact: true }).click();
  await page
    .getByRole('button', {
      name: `Inspect link ${routeName} uses_configured_upstream ${upstreamName}`,
      exact: true,
    })
    .focus();
  await page.keyboard.press('Enter');
  await inspection.getByText(upstreamEvidence, { exact: true }).waitFor();
  await inspection.getByText('Collector outcome: ok', { exact: true }).waitFor();
  await layer.selectOption('applications');
  await page.getByRole('button', { name: 'Inspect calendar', exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Inspect ' + gatewayName, exact: true }).count(), 0);
  await page
    .getByRole('button', {
      name: `Inspect link ${routeName} uses_configured_upstream ${upstreamName}`,
      exact: true,
    })
    .waitFor();
  await page.getByRole('button', { name: 'Table', exact: true }).click();
  await page.getByLabel('Explorer layer', { exact: true }).selectOption('all');
  await host.selectOption('dev');
  await page.getByRole('button', { name: unsafeName, exact: true }).click();
  await impact.getByRole('button', { name: 'Load impact preview', exact: true }).click();
  await impact
    .getByText('Dependency directions are not defined for this resource type.', { exact: true })
    .waitFor();
  assert.equal(await page.evaluate(() => !!window.explorerXSS), false);
  assert.deepEqual(mutations, [], 'Impact preview performed a mutation');
  console.log(
    'Impact browser passed: scoped volume consumer, collector provenance, freshness gaps, unsupported type, cleared resource selection and read-only requests.',
  );
  assert.deepEqual(errors, []);
  console.log(
    'Search browser passed: real API paging, CIDR hosts, related resources, keyboard/mobile inspection and escaped labels.',
  );
  console.log(
    'Explorer browser passed: real API paging, table/tree/graph, keyboard/mobile inspection, grouped hosts, saved views and escaped labels.',
  );
  await host.selectOption('prod');
  await page.getByRole('button', { name: 'calendar', exact: true }).click();
  await report.getByRole('button', { name: 'Generate report', exact: true }).click();
  const related = report.getByRole('region', { name: 'Related inventory', exact: true });
  await related.getByText('3 related resources · 3 recorded relationships', { exact: true }).waitFor();
  const contextRunbook = 'Check the calendar database backup before maintenance.';
  const contextRecovery = 'Restore the calendar snapshot from the fixture repository.';
  await notes.fill(contextRunbook);
  await moreSections.click();
  await report.getByLabel('Disaster recovery', { exact: true }).fill(contextRecovery);
  await report.getByRole('button', { name: 'Save notes', exact: true }).click();
  await report.getByRole('button', { name: 'Refresh report', exact: true }).click();
  assert.equal(await notes.inputValue(), contextRunbook);
  for (const [label, extension] of [
    ['Markdown', 'md'],
    ['JSON', 'json'],
  ]) {
    const pending = page.waitForEvent('download');
    await report.getByRole('button', { name: 'Download ' + label, exact: true }).click();
    const download = await pending;
    const contents = await readFile(await download.path(), 'utf8');
    for (const text of [
      contextRunbook,
      contextRecovery,
      'calendar-network',
      'fixture-database',
      'fixture-data',
    ])
      assert.ok(contents.includes(text), 'Context export lost ' + text);
    if (extension === 'json') {
      const data = JSON.parse(contents);
      assert.equal(data.context.resources.length, 3);
      assert.equal(data.context.resources.find((item) => item.kind === 'docker_volume').dataState, 'stale');
      assert.equal(data.context.limited, false);
    } else assert.ok(contents.includes('## Related inventory'));
  }
  await page.getByRole('button', { name: 'calendar-network', exact: true }).click();
  await report.getByRole('button', { name: 'Generate report', exact: true }).click();
  await related.getByText('3 related resources · 3 recorded relationships', { exact: true }).waitFor();
  assert.equal(await notes.inputValue(), '', 'Network inherited another report’s manual notes');
  const networkDownload = page.waitForEvent('download');
  await report.getByRole('button', { name: 'Download JSON', exact: true }).click();
  const networkReport = JSON.parse(await readFile(await (await networkDownload).path(), 'utf8'));
  assert.equal(networkReport.context.resources.length, 3);
  assert.ok(
    !JSON.stringify(networkReport).includes(contextRunbook),
    'Related project notes leaked into network context',
  );
  assert.ok(!JSON.stringify(networkReport).includes(contextRecovery), 'Related recovery notes leaked');
  assert.deepEqual(errors, []);
  console.log(
    'Context reports browser passed: application/network facts, stale observations, preserved root runbook and Markdown/JSON exports without neighboring notes.',
  );
  await context.close();
} finally {
  await browser.close();
}
