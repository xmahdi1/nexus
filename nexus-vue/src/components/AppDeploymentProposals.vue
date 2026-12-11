<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import { stringify } from 'yaml';
import { proposalSubmissionStep, type PipelineCheck } from '@/lib/app-pipeline';
import AppPipelineBuilder from '@/components/AppPipelineBuilder.vue';
import { api, type AppDelivery, type DeploymentProposal } from '@/lib/api';
import { can } from '@/lib/auth';
import { featureFlags } from '@/lib/features';
import { useConfirm } from '@/composables/useConfirm';
import Button from '@/components/ui/Button.vue';
import Input from '@/components/ui/Input.vue';

const props = defineProps<{ serverId: string }>();
const apps = ref<{ id: string; name: string }[]>([]);
const appId = ref('');
const delivery = ref<AppDelivery>();
const settings = ref<AppDelivery['policy']>();
const digest = ref('');
const busy = ref(false);
const error = ref('');
const workflowEnabled = ref(false);
const canSubmit = computed(() => can('deployments.execute', props.serverId));
const canConfigure = computed(() => canSubmit.value && can('settings.manage'));
const canDeploy = computed(() =>
  ['deployments.execute', 'compose.write', 'servers.execute', 'secrets.use'].every((p) =>
    can(p, props.serverId),
  ),
);
const { confirm } = useConfirm();
const emptyWorkflow = { repository: '', repositoryId: '', workflow: '', branch: '' };
let request: { requestId: string; image: string; policyRevision: number } | undefined;

const workflowTarget = computed(() => {
  const policy = delivery.value?.policy;
  if (!policy?.githubTarget || !canConfigure.value) return undefined;
  return {
    endpoint: location.origin + '/api/hooks/github-proposal',
    target: policy.githubTarget,
    repository: policy.repository,
    branch: policy.github.branch,
    workflow: policy.github.workflow,
  };
});

const workflowStep = computed(() =>
  workflowTarget.value ? stringify([proposalSubmissionStep(workflowTarget.value)]) : '',
);

async function load(id: string) {
  const result = await api.appDelivery.get(props.serverId, id);
  if (appId.value !== id) return;
  delivery.value = result;
  settings.value = { ...result.policy, github: { ...result.policy.github } };
  workflowEnabled.value = !!result.policy.githubTarget;
}

async function run(action: () => Promise<void>) {
  if (busy.value) return;
  error.value = '';
  busy.value = true;
  try {
    await action();
  } catch (cause) {
    error.value = cause instanceof Error ? cause.message : 'Deployment proposals are unavailable.';
  } finally {
    busy.value = false;
  }
}

onMounted(() =>
  run(async () => {
    apps.value = await api.appDelivery.apps(props.serverId);
  }),
);

watch(appId, (id) => {
  delivery.value = undefined;
  settings.value = undefined;
  workflowEnabled.value = false;
  digest.value = '';
  request = undefined;
  if (id) void run(() => load(id));
});

function refresh() {
  const id = appId.value;
  return run(() => load(id));
}

function saveSettings() {
  const id = appId.value;
  const policy = settings.value;
  if (!policy || !canConfigure.value) return;
  return run(async () => {
    const { service, repository, composeRevision, requireSecondReviewer, revision } = policy;
    await api.appDelivery.update(props.serverId, id, {
      service,
      repository,
      composeRevision,
      requireSecondReviewer,
      revision,
      github: workflowEnabled.value ? policy.github : emptyWorkflow,
    });
    await load(id);
  });
}

function savePipeline(checks: PipelineCheck[]) {
  const data = delivery.value;
  const id = appId.value;
  if (!data || !canConfigure.value) return;
  return run(async () => {
    data.pipeline = await api.appDelivery.savePipeline(props.serverId, id, {
      revision: data.pipeline.revision,
      policyRevision: data.policy.revision,
      checks,
    });
  });
}

function propose() {
  const id = appId.value;
  const policy = delivery.value?.policy;
  if (!policy?.revision || !canSubmit.value) return;
  const image = policy.repository + '@' + digest.value.trim();
  if (request?.image !== image || request.policyRevision !== policy.revision) {
    request = { requestId: crypto.randomUUID(), image, policyRevision: policy.revision };
  }
  const input = request;
  return run(async () => {
    await api.appDelivery.propose(props.serverId, id, input);
    request = undefined;
    digest.value = '';
    await load(id);
  });
}

function approve(proposal: DeploymentProposal) {
  if (!proposal.canApprove || !can('deployments.approve', props.serverId)) return;
  const id = appId.value;
  return run(async () => {
    await api.appDelivery.approve(props.serverId, id, proposal.id);
    await load(id);
  });
}

async function deploy(proposal: DeploymentProposal) {
  const id = appId.value;
  const confirmed = await confirm({
    title: 'Deploy approved image?',
    message: `Update ${proposal.service} to ${proposal.image}. Compose may restart the service.`,
    confirmText: 'Deploy image',
    destructive: true,
  });
  if (!confirmed || appId.value !== id || !canDeploy.value) return;
  return run(async () => {
    const result = await api.appDelivery.deploy(props.serverId, id, proposal.id);
    proposal.rollout = result;
  });
}

function rolloutStatus(rollout: NonNullable<DeploymentProposal['rollout']>) {
  if (rollout.state === 'exited')
    return rollout.exitCode === 0 ? 'Image deployed and verified' : 'Rollout failed';
  if (rollout.state === 'not_started') {
    if (rollout.detail === 'reviewed_compose_unavailable' || rollout.detail === 'reviewed_compose_invalid')
      return 'Rollout held. Verify the saved Compose file and its reviewed revision.';
    return 'Rollout held before deployment';
  }
  if (rollout.state === 'unknown') return 'Rollout outcome pending verification';
  return (
    'Rollout ' +
    ({ accepted: 'queued', prepared: 'queued', dispatching: 'starting' }[rollout.state] ?? rollout.state)
  );
}
</script>

<template>
  <section class="space-y-4 rounded-xl border bg-card p-4">
    <h2 class="text-lg font-semibold">Deployment proposals</h2>
    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <p v-if="!busy && !error && !apps.length" class="text-sm text-muted-foreground">No registered apps.</p>
    <div v-if="apps.length" class="flex flex-wrap items-end gap-3">
      <label class="block min-w-48 text-sm">
        Registered app
        <select v-model="appId" :disabled="busy" class="block w-full rounded border bg-background p-2">
          <option value="" disabled>Choose an app</option>
          <option v-for="app in apps" :key="app.id" :value="app.id">{{ app.name }}</option>
        </select>
      </label>
      <Button v-if="appId" variant="outline" :disabled="busy" @click="refresh">Refresh proposals</Button>
    </div>

    <template v-if="delivery && settings">
      <p v-if="delivery.needsRevision" role="status" class="text-sm">
        The registered Compose path changed. Save the reviewed revision again before submitting.
      </p>
      <form v-if="canConfigure" class="space-y-3 rounded border p-3" @submit.prevent="saveSettings">
        <h3 class="font-medium">Delivery settings</h3>
        <div class="grid gap-3 md:grid-cols-3">
          <label class="block text-sm">
            Compose service
            <Input v-model.trim="settings.service" placeholder="web" required :disabled="busy" />
          </label>
          <label class="block text-sm">
            Image repository
            <Input
              v-model.trim="settings.repository"
              placeholder="ghcr.io/example/web"
              required
              :disabled="busy"
            />
          </label>
          <label class="block text-sm">
            Reviewed Compose SHA-256
            <Input v-model.trim="settings.composeRevision" placeholder="sha256:…" required :disabled="busy" />
          </label>
        </div>
        <p class="text-sm text-muted-foreground">Use the SHA-256 digest of the Compose file you reviewed.</p>
        <label class="flex items-center gap-2 text-sm">
          <input v-model="settings.requireSecondReviewer" type="checkbox" :disabled="busy" />
          Require a second reviewer
        </label>
        <label class="flex items-center gap-2 text-sm">
          <input v-model="workflowEnabled" type="checkbox" :disabled="busy" />
          Accept GitHub Actions proposals
        </label>
        <div v-if="workflowEnabled" class="grid gap-3 md:grid-cols-2">
          <label class="block text-sm">
            GitHub repository
            <Input
              v-model.trim="settings.github.repository"
              placeholder="owner/repository"
              required
              :disabled="busy"
            />
          </label>
          <label class="block text-sm">
            GitHub repository ID
            <Input
              v-model.trim="settings.github.repositoryId"
              inputmode="numeric"
              required
              :disabled="busy"
            />
          </label>
          <label class="block text-sm">
            GitHub workflow file
            <Input
              v-model.trim="settings.github.workflow"
              placeholder=".github/workflows/build.yml"
              required
              :disabled="busy"
            />
          </label>
          <label class="block text-sm">
            GitHub branch
            <Input v-model.trim="settings.github.branch" placeholder="main" required :disabled="busy" />
          </label>
        </div>
        <Button type="submit" variant="outline" :disabled="busy">Save delivery settings</Button>
      </form>
      <details v-if="workflowStep && workflowEnabled" class="space-y-2 rounded border p-3">
        <summary class="cursor-pointer text-sm font-medium">GitHub Actions setup</summary>
        <p class="text-sm">
          Enable the GitHub tool in Nexus. In the trusted workflow, grant <code>id-token: write</code> to the
          job and add this step after the build and tests. The runner needs HTTPS access to Nexus, curl and
          jq. Set <code>IMAGE_DIGEST</code> to your build's digest output. Copy the step again after changing
          delivery settings.
        </p>
        <textarea
          aria-label="GitHub Actions step"
          class="w-full rounded border bg-background p-2 font-mono text-xs"
          :value="workflowStep"
          rows="9"
          readonly
          spellcheck="false"
        />
      </details>
      <p v-else-if="!delivery.policy.revision" class="text-sm text-muted-foreground">
        Ask an administrator to configure delivery for this app.
      </p>

      <AppPipelineBuilder
        v-if="workflowEnabled && workflowTarget?.repository.startsWith('ghcr.io/')"
        :key="workflowTarget.target + ':' + delivery.pipeline.revision"
        :draft="delivery.pipeline"
        :busy="busy"
        v-bind="workflowTarget"
        @save="savePipeline"
      />

      <form
        v-if="canSubmit && delivery.policy.revision && !delivery.needsRevision"
        class="flex flex-wrap items-end gap-3"
        @submit.prevent="propose"
      >
        <label class="min-w-52 flex-1 text-sm">
          Image digest for {{ delivery.policy.repository }}
          <Input v-model.trim="digest" placeholder="sha256:…" required :disabled="busy" />
        </label>
        <Button type="submit" :disabled="busy">Submit proposal</Button>
      </form>

      <article v-for="proposal in delivery.proposals" :key="proposal.id" class="space-y-2 rounded border p-3">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <h3 class="font-medium">{{ proposal.service }}</h3>
          <p class="text-sm capitalize">{{ proposal.state }}</p>
        </div>
        <code class="block break-all text-sm">{{ proposal.image }}</code>
        <p v-if="proposal.github.runId" class="break-all text-sm">
          <a
            :href="
              'https://github.com/' + proposal.github.repository + '/actions/runs/' + proposal.github.runId
            "
            class="underline"
            target="_blank"
            rel="noopener noreferrer"
            >GitHub run {{ proposal.github.runId }}</a
          >
          · Attempt {{ proposal.github.runAttempt }} · Commit {{ proposal.github.commit.slice(0, 12) }}
        </p>
        <p class="break-all text-sm text-muted-foreground">Compose revision {{ proposal.composeRevision }}</p>
        <p class="text-sm">
          {{ proposal.github.runId ? 'Authorized by' : 'Submitted by' }}
          {{ delivery.userNames[proposal.submittedBy] || proposal.submittedBy }}
          <template v-if="proposal.approvedBy">
            · Approved by {{ delivery.userNames[proposal.approvedBy] || proposal.approvedBy }}
          </template>
        </p>
        <template v-if="proposal.state === 'pending'">
          <p class="text-sm text-muted-foreground">
            {{ proposal.requireSecondReviewer ? 'Waiting for a second reviewer.' : 'Waiting for approval.' }}
          </p>
          <Button v-if="proposal.canApprove" variant="outline" :disabled="busy" @click="approve(proposal)">
            Approve proposal
          </Button>
        </template>
        <div v-if="proposal.rollout" class="flex flex-wrap items-center gap-3 text-sm">
          <p role="status">{{ rolloutStatus(proposal.rollout) }}</p>
          <RouterLink
            v-if="can('jobs.read', serverId) && can('logs.read', serverId) && can('secrets.use', serverId)"
            :to="{ path: '/jobs', query: { server: serverId, operation: proposal.rollout.id } }"
            class="underline"
            >View rollout in Jobs</RouterLink
          >
        </div>
        <template v-else-if="proposal.state === 'approved' && canDeploy">
          <Button v-if="featureFlags.operationSupervision" :disabled="busy" @click="deploy(proposal)">
            Deploy approved image
          </Button>
          <p v-else class="text-sm text-muted-foreground">
            Enable supervised operations in Settings to deploy this image.
          </p>
        </template>
      </article>
    </template>
  </section>
</template>
