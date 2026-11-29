import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import ts from 'typescript';

async function load(name) {
  const source = ts.transpileModule(
    readFileSync(new URL('../src/lib/' + name + '.ts', import.meta.url), 'utf8'),
    { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } },
  ).outputText;
  return import(`data:text/javascript;base64,${Buffer.from(source).toString('base64')}`);
}
const { documentMetadata, manualDocumentText } = await load('inventory-document');
const { textDiff } = await load('text-diff');

test('legacy report revisions compare without invented manual labels', () => {
  const legacy = { notes: 'Original runbook' };
  const upgraded = { ...legacy, metadata: documentMetadata() };
  assert.equal(manualDocumentText(legacy), 'Original runbook');
  assert.equal(textDiff(manualDocumentText(legacy), manualDocumentText(upgraded)), '');
});

test('a metadata-only edit is visible in report comparisons', () => {
  const notes = 'Original runbook';
  const before = { notes, metadata: documentMetadata({ owner: 'Platform team', environment: 'lab' }) };
  const after = { notes, metadata: { ...before.metadata, owner: 'Operations team' } };
  const diff = textDiff(manualDocumentText(before), manualDocumentText(after));
  assert.ok(diff.includes('-Owner: Platform team'));
  assert.ok(diff.includes('+Owner: Operations team'));
  assert.ok(!diff.includes('-Original runbook') && !diff.includes('+Original runbook'));
});
