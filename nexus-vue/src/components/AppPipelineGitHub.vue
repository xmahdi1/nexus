<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { api, type DeploymentProposal, type GitHubConnection, type GitHubPipelineActivity } from '@/lib/api';
import { can } from '@/lib/auth';
import Button from '@/components/ui/Button.vue';
import GitHubWorkflowEditor from '@/components/GitHubWorkflowEditor.vue';

const props = defineProps<{
  serverId: string;
  repo: string;
  repositoryId: string;
  branch: string;
  workflow: string;
  draft?: string;
  canDraft: boolean;
  proposals: DeploymentProposal[];
}>();
const emit = defineEmits<{ refreshProposals: []; importWorkflow: [content: string] }>();
const scopes = computed(() =>
  [props.serverId, ''].filter((scope) => can('github.actions.read', scope) && can('secrets.use', scope)),
);
const options = ref<GitHubConnection[]>([]);
const connectionID = ref('');
const selected = computed(() => options.value.find((row) => row.id === connectionID.value));
const editing = ref(false);
const pullRequests = ref(false);
const runID = ref(0);
const loading = ref(false);
const error = ref('');
const activity = ref<GitHubPipelineActivity>();
let epoch = 0;
const canReview = computed(() => {
  const connection = selected.value;
  return !!connection && props.canDraft && can('github.workflows.read', connection.serverId);
});
const review = computed(() => ({ branch: props.branch, content: props.draft || '' }));
const proposal = computed(() => {
  const run = activity.value?.selected;
  if (!run || pullRequests.value || (run.event !== 'push' && run.event !== 'workflow_dispatch')) return;
  return props.proposals.find(
    (entry) =>
      entry.github.repository.toLowerCase() === props.repo.toLowerCase() &&
      entry.github.runId === String(run.id) &&
      entry.github.runAttempt === String(run.run_attempt) &&
      entry.github.commit === run.head_sha,
  );
});

function status(value: string) {
  return value.replaceAll('_', ' ');
}

async function connect() {
  const current = ++epoch;
  options.value = [];
  connectionID.value = '';
  editing.value = false;
  activity.value = undefined;
  error.value = '';
  if (!scopes.value.length) {
    loading.value = false;
    return;
  }
  loading.value = true;
  try {
    const results = await Promise.allSettled(
      scopes.value.map((scope) => api.githubActions.connections(scope)),
    );
    if (current !== epoch) return;
    options.value = results.flatMap((result, index) =>
      result.status === 'fulfilled'
        ? result.value.filter(
            (row) =>
              row.serverId === scopes.value[index] &&
              !row.disabled &&
              String(row.repositoryId) === props.repositoryId &&
              (row.owner + '/' + row.name).toLowerCase() === props.repo.toLowerCase(),
          )
        : [],
    );
    if (!options.value.length && results.some((result) => result.status === 'rejected')) {
      error.value = 'GitHub connections could not be loaded.';
    }
    connectionID.value = options.value[0]?.id || '';
  } finally {
    if (current === epoch) loading.value = false;
  }
}

async function refresh(clear = false) {
  const row = selected.value;
  if (!row || !scopes.value.includes(row.serverId)) return;
  const current = ++epoch;
  error.value = '';
  if (clear) activity.value = undefined;
  loading.value = true;
  try {
    const data = await api.githubActions.pipelineActivity(row.serverId, row.id, {
      path: props.workflow,
      branch: props.branch,
      pullRequests: pullRequests.value,
      ...(runID.value ? { runId: runID.value } : {}),
    });
    if (current !== epoch) return;
    activity.value = data;
    emit('refreshProposals');
  } catch (e) {
    if (current !== epoch) return;
    activity.value = undefined;
    error.value = e instanceof Error ? e.message : 'GitHub activity is unavailable.';
  } finally {
    if (current === epoch) loading.value = false;
  }
}

watch(
  () => [scopes.value.join(','), props.repo, props.repositoryId, props.workflow, props.branch].join('|'),
  connect,
  {
    immediate: true,
    flush: 'sync',
  },
);
watch(connectionID, () => {
  editing.value = false;
  if (runID.value) runID.value = 0;
  else if (connectionID.value) void refresh(true);
});
watch(pullRequests, () => {
  if (runID.value) runID.value = 0;
  else void refresh(true);
});
watch(runID, () => void refresh(true));
watch(canReview, (value) => {
  if (!value) editing.value = false;
});
const timer = setInterval(() => {
  if (
    !loading.value &&
    !document.hidden &&
    activity.value?.selected?.status !== 'completed' &&
    activity.value?.selected
  ) {
    void refresh();
  }
}, 20_000);
onUnmounted(() => {
  epoch++;
  clearInterval(timer);
});
</script>

<template>
  <section aria-label="Pipeline activity" class="space-y-4 rounded-lg border p-4">
    <h3 class="font-medium">Pipeline activity</h3>
    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <p v-if="!options.length && !loading" class="text-sm text-muted-foreground">
      Connect {{ repo }} in Automation → GitHub Actions to see its runs and review workflow changes.
    </p>
    <template v-if="selected">
      <label v-if="options.length > 1" class="block text-sm">
        GitHub connection
        <select v-model="connectionID" class="block rounded border bg-background p-2" :disabled="loading">
          <option v-for="row in options" :key="row.id" :value="row.id">
            {{ row.serverId ? 'This server' : 'Shared' }} · Installation {{ row.installationId }}
          </option>
        </select>
      </label>
      <div class="flex flex-wrap items-end gap-3">
        <label class="block text-sm">
          Run source
          <select v-model="pullRequests" :disabled="loading" class="block rounded border bg-background p-2">
            <option :value="false">{{ branch }} branch</option>
            <option :value="true">Pull requests</option>
          </select>
        </label>
        <label v-if="activity?.runs.length" class="block text-sm">
          Workflow run
          <select v-model="runID" :disabled="loading" class="block rounded border bg-background p-2">
            <option :value="0">Latest run</option>
            <option v-for="row in activity.runs" :key="row.id" :value="row.id">
              #{{ row.id }} · {{ row.head_sha.slice(0, 10) }}
            </option>
          </select>
        </label>
        <Button variant="outline" :disabled="loading" @click="refresh()">Refresh run status</Button>
        <Button v-if="canReview" variant="outline" :aria-expanded="editing" @click="editing = !editing">
          Review workflow change
        </Button>
      </div>
      <GitHubWorkflowEditor
        v-if="editing && canReview"
        :key="selected.id + workflow"
        :server-id="selected.serverId"
        :connection-id="selected.id"
        :repository="repo"
        :workflow-path="workflow"
        :review="review"
        @import="emit('importWorkflow', $event)"
      />
      <p v-if="activity && !activity.installed" class="text-sm">
        GitHub has no visible workflow at {{ workflow }}.
      </p>
      <p v-else-if="activity && !activity.selected" class="text-sm">
        No matching runs in the latest results.
      </p>
      <template v-if="activity?.selected">
        <p class="text-sm break-all">
          <a
            :href="'https://github.com/' + repo + '/actions/runs/' + activity.selected.id"
            target="_blank"
            rel="noopener noreferrer"
            class="underline"
            >Run {{ activity.selected.id }}</a
          >
          · Attempt {{ activity.selected.run_attempt }} ·
          {{ status(activity.selected.conclusion ?? activity.selected.status) }}
        </p>
        <div v-for="job in activity.jobs" :key="job.id" class="space-y-2 rounded border p-3">
          <div class="flex flex-wrap justify-between gap-2 text-sm">
            <h4 class="font-medium">{{ job.name }}</h4>
            <span>{{ status(job.conclusion ?? job.status) }}</span>
          </div>
          <ol v-if="job.steps?.length" class="space-y-1">
            <li
              v-for="step in job.steps"
              :key="step.number"
              class="flex flex-wrap justify-between gap-2 text-sm text-muted-foreground"
            >
              <span>{{ step.name }}</span><span>{{ status(step.conclusion ?? step.status) }}</span>
            </li>
          </ol>
        </div>
        <div v-if="proposal" class="rounded border p-3 text-sm">
          <p>Proposal {{ status(proposal.state) }}</p>
          <p v-if="proposal.rollout">
            {{
              proposal.rollout.state === 'exited'
                ? proposal.rollout.exitCode === 0
                  ? 'Rollout verified'
                  : 'Rollout failed'
                : 'Rollout ' + status(proposal.rollout.state)
            }}
          </p>
          <p v-else-if="proposal.state === 'approved'">Ready to deploy</p>
        </div>
      </template>
    </template>
    <p v-if="loading && !activity" role="status" class="text-sm text-muted-foreground">
      Loading GitHub activity…
    </p>
  </section>
</template>
