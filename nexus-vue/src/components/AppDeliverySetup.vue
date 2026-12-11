<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { api, type DeliveryPolicy, type GitHubConnection, type GitHubWorkflow } from '@/lib/api';
import { can } from '@/lib/auth';
import Button from '@/components/ui/Button.vue';
import Input from '@/components/ui/Input.vue';

const props = defineProps<{ serverId: string; appId: string; policy: DeliveryPolicy; saving: boolean }>();
const emit = defineEmits<{ save: [policy: DeliveryPolicy, existing: boolean]; close: [] }>();
const target = ref<Awaited<ReturnType<typeof api.appDelivery.preflight>>>();
const draft = ref({ ...props.policy, github: { ...props.policy.github } });
const source = ref<'new' | 'existing'>('new');
const connections = ref<GitHubConnection[]>([]);
const connectionId = ref('');
const selected = computed(() => connections.value.find((row) => row.id === connectionId.value));
const branches = ref<string[]>([]);
const workflows = ref<GitHubWorkflow[]>([]);
const loading = ref(false);
const error = ref('');
const checked = ref('');
const step = ref(1);
let epoch = 0;

const scopes = computed(() =>
  [props.serverId, ''].filter((scope) =>
    ['github.actions.read', 'github.workflows.read', 'secrets.use'].every((p) => can(p, scope)),
  ),
);
const canInspect = computed(() => ['compose.read', 'secrets.use'].every((p) => can(p, props.serverId)));
const workflowKey = computed(() =>
  JSON.stringify([connectionId.value, source.value, draft.value.github.branch, draft.value.github.workflow]),
);
const verified = computed(() => !!selected.value && checked.value === workflowKey.value);
const blocked = computed(() => loading.value || props.saving);
const validTarget = computed(
  () => !!target.value?.services.includes(draft.value.service) && !!draft.value.repository,
);

async function run(action: (current: () => boolean) => Promise<void>) {
  const request = ++epoch;
  const current = () => request === epoch;
  error.value = '';
  loading.value = true;
  try {
    await action(current);
  } catch (e) {
    if (current()) error.value = e instanceof Error ? e.message : 'Setup check failed.';
  } finally {
    if (current()) loading.value = false;
  }
}

function inspect() {
  target.value = undefined;
  return run(async (current) => {
    const result = await api.appDelivery.preflight(props.serverId, props.appId);
    if (!current() || !canInspect.value) return;
    target.value = result;
    draft.value.composeRevision = result.revision;
    if (!result.services.includes(draft.value.service)) draft.value.service = result.services[0] || '';
  });
}

async function selectConnection(row: GitHubConnection) {
  branches.value = [];
  workflows.value = [];
  checked.value = '';
  if (row.repositoryId.toString() !== draft.value.github.repositoryId) {
    draft.value.github.branch = '';
    draft.value.github.workflow = '.github/workflows/nexus-delivery.yml';
  }
  draft.value.github.repository = `${row.owner}/${row.name}`;
  draft.value.github.repositoryId = String(row.repositoryId);
  await run(async (current) => {
    const [branchList, workflowList] = await Promise.all([
      api.githubActions.workflowBranches(row.serverId, row.id),
      api.githubActions.workflows(row.serverId, row.id, 1).catch(() => undefined),
    ]);
    if (!current() || !scopes.value.includes(row.serverId)) return;
    branches.value = branchList;
    workflows.value = workflowList?.workflows || [];
  });
}

function loadConnections() {
  step.value = 2;
  if (!scopes.value.length) return;
  void run(async (current) => {
    const allowed = scopes.value;
    const results = await Promise.allSettled(allowed.map((scope) => api.githubActions.connections(scope)));
    if (!current()) return;
    connections.value = results.flatMap((result, index) =>
      result.status === 'fulfilled'
        ? result.value.filter((row) => row.serverId === allowed[index] && !row.disabled)
        : [],
    );
    if (!connections.value.length && results.some((result) => result.status === 'rejected')) {
      error.value = 'GitHub connections could not be loaded.';
    }
    const existing = connections.value.find(
      (row) => String(row.repositoryId) === draft.value.github.repositoryId,
    );
    const id = (existing || connections.value[0])?.id || '';
    if (id && id === connectionId.value && selected.value) void selectConnection(selected.value);
    else connectionId.value = id;
  });
}

watch(connectionId, () => {
  if (selected.value) void selectConnection(selected.value);
});
watch([canInspect, () => scopes.value.join(',')], () => {
  epoch++;
  loading.value = false;
  checked.value = '';
  connections.value = [];
  connectionId.value = '';
  target.value = undefined;
  step.value = 1;
});
watch(workflowKey, () => (checked.value = ''), { flush: 'sync' });

function verifyWorkflow() {
  const row = selected.value;
  if (!row) return;
  const { branch, workflow } = draft.value.github;
  const key = workflowKey.value;
  void run(async (current) => {
    const file = await api.githubActions.workflowFile(row.serverId, row.id, branch, workflow, true);
    if (!current() || key !== workflowKey.value) return;
    if (file.missing !== true && source.value === 'new')
      throw new Error('Choose a new file name or use this workflow.');
    if (file.missing === true && source.value === 'existing')
      throw new Error('Choose a workflow that exists on this branch.');
    checked.value = key;
    step.value = 3;
  });
}

function save() {
  if (!verified.value || !validTarget.value || blocked.value) return;
  emit('save', { ...draft.value, github: { ...draft.value.github } }, source.value === 'existing');
}

onMounted(() => {
  if (canInspect.value) void inspect();
});
onUnmounted(() => epoch++);
</script>

<template>
  <section aria-label="CI/CD setup" class="space-y-4 rounded-lg border p-4">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <h3 class="font-medium">Set up CI/CD</h3>
      <Button variant="ghost" :disabled="saving" @click="emit('close')">Close setup</Button>
    </div>
    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <p v-if="loading" role="status" class="text-sm text-muted-foreground">
      Checking {{ step === 1 ? 'the Compose host' : 'GitHub' }}…
    </p>
    <template v-if="step === 1">
      <h4 class="text-sm font-medium">Deployment target</h4>
      <p v-if="!canInspect" class="text-sm text-muted-foreground">
        Setup needs Compose read and credential access on this host.
      </p>
      <Button v-else-if="!target" variant="outline" :disabled="blocked" @click="inspect"
        >Check Compose host</Button
      >
      <template v-else>
        <p class="text-sm">Docker and Compose responded. The saved recipe was read successfully.</p>
        <p v-if="!target.services.length" class="text-sm text-muted-foreground">
          Choose an app with a service that uses a prebuilt image.
        </p>
        <form v-else class="space-y-3" @submit.prevent="loadConnections">
          <label class="block text-sm"
            >Service to deploy
            <select v-model="draft.service" class="block w-full rounded border bg-background p-2" required>
              <option v-for="service in target.services" :key="service">{{ service }}</option>
            </select>
          </label>
          <label class="block text-sm"
            >Container image repository
            <Input
              v-model.trim="draft.repository"
              placeholder="ghcr.io/example/web"
              required
              maxlength="255"
            />
          </label>
          <Button type="submit" :disabled="blocked || !validTarget">Choose GitHub workflow</Button>
        </form>
      </template>
    </template>
    <template v-else-if="step === 2">
      <h4 class="text-sm font-medium">GitHub workflow</h4>
      <p v-if="!connections.length && !loading" class="text-sm text-muted-foreground">
        Enable GitHub in Settings and connect a repository with workflow read access in Automation.
      </p>
      <form v-if="connections.length" class="space-y-3" @submit.prevent="verifyWorkflow">
        <label class="block text-sm"
          >Repository connection
          <select
            v-model="connectionId"
            :disabled="blocked"
            class="block w-full rounded border bg-background p-2"
            required
          >
            <option v-for="row in connections" :key="row.id" :value="row.id">
              {{ row.owner }}/{{ row.name }} · {{ row.serverId ? 'This server' : 'Shared' }}
            </option>
          </select>
        </label>
        <label class="block text-sm"
          >Workflow source
          <select v-model="source" :disabled="blocked" class="block w-full rounded border bg-background p-2">
            <option value="new">Create a workflow draft</option>
            <option value="existing">Connect an existing workflow</option>
          </select>
        </label>
        <label class="block text-sm"
          >Deployment branch
          <Input
            v-model.trim="draft.github.branch"
            list="delivery-branches"
            :disabled="blocked"
            placeholder="Choose or enter a branch"
            required
            maxlength="200"
          />
        </label>
        <datalist id="delivery-branches">
          <option v-for="branch in branches" :key="branch" :value="branch" />
        </datalist>
        <label class="block text-sm"
          >Workflow file
          <Input
            v-model.trim="draft.github.workflow"
            :list="source === 'existing' ? 'delivery-workflows' : undefined"
            :disabled="blocked"
            required
            maxlength="160"
          />
        </label>
        <datalist id="delivery-workflows">
          <option v-for="workflow in workflows" :key="workflow.id" :value="workflow.path" />
        </datalist>
        <Button
          type="submit"
          :disabled="blocked || (source === 'new' && !draft.repository.startsWith('ghcr.io/'))"
          >Review setup</Button
        >
        <p
          v-if="source === 'new' && !draft.repository.startsWith('ghcr.io/')"
          class="text-sm text-muted-foreground"
        >
          The workflow builder uses GHCR. Choose an existing workflow for another registry.
        </p>
      </form>
      <Button variant="ghost" :disabled="blocked" @click="step = 1">Back</Button>
    </template>
    <template v-else>
      <h4 class="text-sm font-medium">Review delivery settings</h4>
      <p class="text-sm break-all">
        {{ draft.github.repository }} · {{ draft.github.branch }} · {{ draft.github.workflow }}
      </p>
      <p class="text-sm break-all">{{ draft.service }} receives images from {{ draft.repository }}.</p>
      <p class="font-mono text-xs break-all">{{ draft.composeRevision }}</p>
      <p v-if="source === 'new'" class="text-sm">
        The draft uses GitHub-hosted Linux runners. Pull requests run checks. The selected branch publishes
        the image and sends the proposal. GitHub checks write access to the package during the build.
      </p>
      <p v-else class="text-sm">
        Add the Nexus submission step to the existing workflow after its build and tests.
      </p>
      <label class="block text-sm"
        >Environment
        <Input v-model.trim="draft.environment" :disabled="saving" placeholder="Staging" maxlength="48"
      /></label>
      <label class="flex items-center gap-2 text-sm"
        ><input v-model="draft.requireSecondReviewer" type="checkbox" :disabled="saving" /> Require a second
        reviewer</label
      >
      <label class="flex items-center gap-2 text-sm"
        ><input v-model="draft.requireHealth" type="checkbox" :disabled="saving" /> Require a passing
        container health check</label
      >
      <label class="flex items-center gap-2 text-sm"
        ><input v-model="draft.requireAttestation" type="checkbox" :disabled="saving" /> Require a signed
        GitHub build attestation</label
      >
      <p v-if="draft.requireAttestation" class="text-sm">
        The destination needs an authenticated GitHub CLI.
      </p>
      <div class="flex flex-wrap gap-2">
        <Button :disabled="blocked || !verified" @click="save">Save delivery setup</Button>
        <Button variant="ghost" :disabled="blocked" @click="step = 2">Back</Button>
      </div>
    </template>
  </section>
</template>
