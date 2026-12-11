import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import ts from 'typescript';
import { parse } from 'yaml';

const source = readFileSync(new URL('../src/lib/app-pipeline.ts', import.meta.url), 'utf8');
const compiled = ts
  .transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ES2022 } })
  .outputText.replace("from 'yaml'", `from ${JSON.stringify(import.meta.resolve('yaml'))}`);
const { buildAppWorkflow, importAppWorkflow, proposalSubmissionStep } = await import(
  'data:text/javascript;base64,' + Buffer.from(compiled).toString('base64')
);

const target = {
  endpoint: 'https://nexus.example.test/api/hooks/github-proposal',
  target: 'a'.repeat(32),
  repository: 'ghcr.io/example/web',
  branch: 'main',
};

test('visual checks retain their order and the release job receives its own credentials', () => {
  const checks = [
    { kind: 'go', directory: 'backend' },
    { kind: 'node', directory: 'frontend' },
    { kind: 'dockerfile', directory: '.' },
  ];
  const workflow = parse(buildAppWorkflow(target, checks));
  assert.deepEqual(workflow.on.push.branches, ['main']);
  assert.deepEqual(workflow.on.pull_request.branches, ['main']);
  assert.deepEqual(workflow.permissions, {});
  const { verify, publish } = workflow.jobs;
  assert.deepEqual(verify.permissions, { contents: 'read' });
  assert.equal(verify.if, "github.event_name == 'pull_request' || github.ref == 'refs/heads/main'");
  assert.equal(verify.steps[0].with['persist-credentials'], false);
  assert.deepEqual(
    verify.steps.filter((step) => step.run).map((step) => step.name),
    ['Run Go tests', 'Run Node tests', 'Check Dockerfile'],
  );
  assert.equal(publish.needs, 'verify');
  assert.equal(publish.if, "github.event_name != 'pull_request' && github.ref == 'refs/heads/main'");
  assert.equal(publish.permissions['id-token'], 'write');
  assert.equal(publish.steps.at(-1).env.NEXUS_TARGET, target.target);
  assert.equal(publish.steps.at(-1).env.IMAGE_DIGEST, '${{ steps.build.outputs.digest }}');
  assert.match(publish.steps.find((step) => step.id === 'build').run, /containerimage\.digest/);
  for (const step of [...verify.steps, ...publish.steps]) {
    if (step.run) assert.equal(spawnSync('bash', ['-n'], { input: step.run }).status, 0, step.name);
  }
  assert.equal(proposalSubmissionStep(target).env.NEXUS_URL, target.endpoint);
});

test('unsupported stage input produces no workflow', () => {
  assert.equal(buildAppWorkflow(target, []), '');
  assert.equal(buildAppWorkflow(target, [{ kind: 'go', directory: '../other' }]), '');
  assert.equal(buildAppWorkflow(target, [{ kind: 'go', directory: 'valid; invalid' }]), '');
  assert.equal(buildAppWorkflow(target, [{ kind: 'shell', directory: '.' }]), '');
  assert.equal(
    buildAppWorkflow({ ...target, repository: 'quay.io/fixture/web' }, [{ kind: 'go', directory: '.' }]),
    '',
  );
});

test('a required attestation is created for the published digest before proposal submission', () => {
  const { jobs } = parse(
    buildAppWorkflow({ ...target, requireAttestation: true }, [{ kind: 'dockerfile', directory: '.' }]),
  );
  assert.equal(jobs.verify.permissions.attestations, undefined);
  assert.equal(jobs.publish.permissions.attestations, 'write');
  const attestation = jobs.publish.steps.at(-2);
  assert.match(attestation.uses, /^actions\/attest-build-provenance@[a-f0-9]{40}$/);
  assert.equal(attestation.with['subject-digest'], jobs.publish.steps.at(-1).env.IMAGE_DIGEST);
});

test('import reconstructs typed checks and rejects custom steps, triggers and permissions', () => {
  const checks = [
    { kind: 'go', directory: 'backend' },
    { kind: 'node', directory: 'web' },
  ];
  const generated = buildAppWorkflow(target, checks);
  assert.deepEqual(importAppWorkflow(generated, target), checks);
  assert.equal(importAppWorkflow(generated.replace('npm ci && npm test', 'npm test'), target), undefined);
  assert.equal(importAppWorkflow(generated.replace('packages: write', 'packages: read'), target), undefined);
  assert.equal(
    importAppWorkflow(generated.replace('pull_request:', 'pull_request_target:'), target),
    undefined,
  );
});
