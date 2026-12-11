import { parse, stringify } from 'yaml';

export type TestStage = 'dockerfile' | 'node' | 'go';

export const testStageLabels: Record<TestStage, string> = {
  dockerfile: 'Check Dockerfile',
  node: 'Run Node tests',
  go: 'Run Go tests',
};

export interface PipelineCheck {
  kind: TestStage;
  directory: string;
}

interface WorkflowTarget {
  endpoint: string;
  target: string;
}

export function proposalSubmissionStep({ endpoint, target }: WorkflowTarget) {
  return {
    name: 'Submit Nexus deployment proposal',
    shell: 'bash',
    env: {
      NEXUS_URL: endpoint,
      NEXUS_TARGET: target,
      IMAGE_DIGEST: '${{ steps.build.outputs.digest }}',
    },
    run:
      [
        'set -euo pipefail',
        'audience="nexus:deploy:$NEXUS_TARGET:$IMAGE_DIGEST"',
        'token=$(curl -fsS --proto "=https" --max-time 20 --get \\',
        '  -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \\',
        '  --data-urlencode "audience=$audience" "$ACTIONS_ID_TOKEN_REQUEST_URL" | jq -er .value)',
        'jq -cn --arg target "$NEXUS_TARGET" --arg digest "$IMAGE_DIGEST" \\',
        '  \'{target: $target, digest: $digest}\' | curl -fsS --proto "=https" --max-time 20 \\',
        '  -H "Authorization: Bearer $token" -H "Content-Type: application/json" \\',
        '  --data-binary @- "$NEXUS_URL"',
      ].join('\n') + '\n',
  };
}

export function validCheckDirectory(directory: string) {
  return (
    directory === '.' ||
    (/^[a-zA-Z0-9._/-]{1,120}$/.test(directory) &&
      directory.split('/').every((part) => part && part !== '.' && part !== '..'))
  );
}

const checkout = {
  name: 'Check out source',
  uses: 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
  with: { 'persist-credentials': false },
};

export function buildAppWorkflow(
  delivery: WorkflowTarget & { branch: string; repository: string; requireAttestation?: boolean },
  checks: PipelineCheck[],
) {
  if (
    !/^ghcr\.io\/[a-z0-9][a-z0-9._/-]+$/.test(delivery.repository) ||
    !/^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$/.test(delivery.branch) ||
    !/^[a-f0-9]{32}$/.test(delivery.target) ||
    checks.length === 0 ||
    checks.length > 8 ||
    checks.some(
      (check) => !Object.hasOwn(testStageLabels, check.kind) || !validCheckDirectory(check.directory),
    )
  )
    return '';

  const testSteps = checks.flatMap(({ kind, directory }) => {
    const commands = {
      dockerfile: 'docker buildx build --check .',
      node: 'npm ci && npm test',
      go: 'go test ./...',
    };
    const prepare =
      kind === 'node'
        ? {
            uses: 'actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1',
            with: { 'node-version': '22' },
          }
        : kind === 'go'
          ? {
              uses: 'actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5',
              with: { 'go-version-file': directory === '.' ? 'go.mod' : directory + '/go.mod', cache: false },
            }
          : undefined;
    const run = { name: testStageLabels[kind], 'working-directory': directory, run: commands[kind] };
    return prepare ? [prepare, run] : [run];
  });

  const releaseBranch = "github.ref == 'refs/heads/" + delivery.branch + "'";
  const attestation = delivery.requireAttestation
    ? [
        {
          name: 'Attest build provenance',
          uses: 'actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8',
          with: {
            'subject-name': delivery.repository,
            'subject-digest': '${{ steps.build.outputs.digest }}',
            'push-to-registry': true,
          },
        },
      ]
    : [];
  return stringify({
    name: 'Build and propose app release',
    on: {
      pull_request: { branches: [delivery.branch] },
      push: { branches: [delivery.branch] },
      workflow_dispatch: {},
    },
    permissions: {},
    concurrency: {
      group: 'nexus-app-' + delivery.target + '-${{ github.ref }}',
      'cancel-in-progress': false,
    },
    jobs: {
      verify: {
        if: "github.event_name == 'pull_request' || " + releaseBranch,
        'runs-on': 'ubuntu-24.04',
        'timeout-minutes': 15,
        permissions: { contents: 'read' },
        steps: [checkout, ...testSteps],
      },
      publish: {
        if: "github.event_name != 'pull_request' && " + releaseBranch,
        needs: 'verify',
        'runs-on': 'ubuntu-24.04',
        'timeout-minutes': 25,
        permissions: {
          contents: 'read',
          packages: 'write',
          'id-token': 'write',
          ...(delivery.requireAttestation ? { attestations: 'write' } : {}),
        },
        steps: [
          checkout,
          {
            name: 'Sign in to GitHub Container Registry',
            env: { GHCR_TOKEN: '${{ secrets.GITHUB_TOKEN }}' },
            run: 'printf "%s" "$GHCR_TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin',
          },
          {
            name: 'Build and push image',
            id: 'build',
            shell: 'bash',
            env: { NEXUS_IMAGE: delivery.repository },
            run:
              [
                'set -euo pipefail',
                'metadata="$RUNNER_TEMP/nexus-image.json"',
                'docker buildx build --push --tag "$NEXUS_IMAGE:run-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT" \\',
                '  --metadata-file "$metadata" .',
                'digest=$(jq -er \'.["containerimage.digest"]\' "$metadata")',
                '[[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]',
                'printf "digest=%s\\n" "$digest" >> "$GITHUB_OUTPUT"',
              ].join('\n') + '\n',
          },
          ...attestation,
          proposalSubmissionStep(delivery),
        ],
      },
    },
  });
}

// Import only workflows this builder can represent exactly. Compare all job,
// trigger and permission settings so custom stages stay in the repository.
export function importAppWorkflow(content: string, delivery: Parameters<typeof buildAppWorkflow>[0]) {
  if (!content || content.length > 32768) return;
  const normalize = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(normalize);
    if (!value || typeof value !== 'object') return value;
    return Object.fromEntries(
      Object.entries(value)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([key, child]) => [key, normalize(child)]),
    );
  };
  try {
    const existing = parse(content, { maxAliasCount: 20 });
    const steps: unknown = existing?.jobs?.verify?.steps;
    if (!Array.isArray(steps)) return;
    const checks: PipelineCheck[] = [];
    for (const step of steps) {
      const kind = (Object.keys(testStageLabels) as TestStage[]).find(
        (key) => testStageLabels[key] === step?.name,
      );
      if (kind && typeof step['working-directory'] === 'string') {
        checks.push({ kind, directory: step['working-directory'] });
      }
    }
    const generated = buildAppWorkflow(delivery, checks);
    if (generated && JSON.stringify(normalize(parse(generated))) === JSON.stringify(normalize(existing))) {
      return checks;
    }
  } catch {
    return;
  }
}
