<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { toast } from 'vue-sonner';
import { stringify } from 'yaml';
import {
  buildAppWorkflow,
  importAppWorkflow,
  proposalSubmissionStep,
  type PipelineCheck,
} from '@/lib/app-pipeline';
import AppPipelineBuilder from '@/components/AppPipelineBuilder.vue';
import AppPipelineGitHub from '@/components/AppPipelineGitHub.vue';
import AppReleasePromotion from '@/components/AppReleasePromotion.vue';
import AppDeliverySetup from '@/components/AppDeliverySetup.vue';
import { api, type AppDelivery, type DeliveryPolicy, type DeploymentProposal } from '@/lib/api';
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
const showActivity = ref(false);
const showSetup = ref(false);
const promotion = ref('');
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
  if (!policy?.githubTarget) return undefined;
  return {
    endpoint: location.origin + '/api/hooks/github-proposal',
    target: policy.githubTarget,
    repository: policy.repository,
    branch: policy.github.branch,
    workflow: policy.github.workflow,
    requireAttestation: policy.requireAttestation,
  };
});

const workflowStep = computed(() =>
  workflowTarget.value && canConfigure.value ? stringify([proposalSubmissionStep(workflowTarget.value)]) : '',
);
const savedWorkflow = computed(() => {
  const draft = delivery.value?.pipeline;
  return draft?.revision && workflowTarget.value && canConfigure.value
    ? buildAppWorkflow(workflowTarget.value, draft.checks)
    : undefined;
});

async function load(id: string) {
  const result = await api.appDelivery.get(props.serverId, id);
  if (appId.value !== id) return;
  delivery.value = result;
  settings.value = { ...result.policy, github: { ...result.policy.github } };
  workflowEnabled.value = !!result.policy.githubTarget;
}

async function run(action: () => Promise<void>) {
  if (busy.value) return;
  viewRevision++;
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
  showActivity.value = false;
  showSetup.value = false;
  promotion.value = '';
  digest.value = '';
  request = undefined;
  if (id) void run(() => load(id));
});

function refresh() {
  const id = appId.value;
  return run(() => load(id));
}

async function refreshProposals() {
  const id = appId.value;
  const current = delivery.value;
  if (!current || busy.value || refreshingProposals) return;
  const revision = viewRevision;
  refreshingProposals = true;
  try {
    const result = await api.appDelivery.get(props.serverId, id);
    if (delivery.value !== current || busy.value || id !== appId.value || revision !== viewRevision) return;
    const previous = new Map(current.proposals.map((proposal) => [proposal.id, proposal]));
    let completed = 0;
    let needsAttention = 0;
    let readyForReview = 0;
    for (const proposal of result.proposals) {
      const old = previous.get(proposal.id);
      if (proposal.canApprove && !old?.canApprove) readyForReview++;
      if (proposal.rollout?.finishedAt && !old?.rollout?.finishedAt) {
        if (proposal.rollout.state === 'exited' && proposal.rollout.exitCode === 0) completed++;
        else needsAttention++;
      }
    }
    current.proposals = result.proposals;
    if (readyForReview || completed || needsAttention) {
      const updates = [
        readyForReview && `${readyForReview} ready for approval`,
        completed && `${completed} rollout${completed === 1 ? '' : 's'} verified`,
        needsAttention &&
          (needsAttention === 1 ? '1 rollout needs attention' : `${needsAttention} rollouts need attention`),
      ];
      toast.info(updates.filter(Boolean).join(' · '));
    }
  } catch (e) {
    if (delivery.value === current && [401, 403, 404].includes((e as { status?: number })?.status || 0)) {
      delivery.value = undefined;
      error.value = 'App access changed. Refresh proposals to check access.';
    }
  } finally {
    refreshingProposals = false;
  }
}
let refreshingProposals = false;
let viewRevision = 0;
const refreshTimer = setInterval(() => {
  if (!document.hidden) void refreshProposals();
}, 20_000);
onUnmounted(() => {
  clearInterval(refreshTimer);
  delivery.value = undefined;
});

function saveSettings() {
  const policy = settings.value;
  if (policy) return updateSettings(policy, workflowEnabled.value);
}

function saveSetup(policy: DeliveryPolicy, existing: boolean) {
  return updateSettings(policy, true, () => {
    showSetup.value = false;
    showActivity.value = existing;
  });
}

function updateSettings(policy: DeliveryPolicy, githubEnabled: boolean, saved?: () => void) {
  const id = appId.value;
  if (!canConfigure.value) return;
  return run(async () => {
    const {
      service,
      repository,
      composeRevision,
      requireSecondReviewer,
      revision,
      environment,
      requireHealth,
    } = policy;
    await api.appDelivery.update(props.serverId, id, {
      service,
      repository,
      composeRevision,
      requireSecondReviewer,
      revision,
      environment,
      requireHealth,
      requireAttestation: githubEnabled && policy.requireAttestation,
      github: githubEnabled ? policy.github : emptyWorkflow,
    });
    await load(id);
    saved?.();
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

function importWorkflow(content: string) {
  if (!workflowTarget.value || !canConfigure.value) return;
  const checks = importAppWorkflow(content, workflowTarget.value);
  if (!checks) {
    error.value =
      'This workflow has settings the visual builder cannot represent. Review its YAML in GitHub.';
    return;
  }
  return savePipeline(checks);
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

const rollbackRequests = new Map<string, string>();
function proposeRollback(proposal: DeploymentProposal) {
  const policy = delivery.value?.policy;
  if (!policy || !can('deployments.rollback', props.serverId) || !canSubmit.value) return;
  const id = appId.value;
  let requestId = rollbackRequests.get(proposal.id);
  if (!requestId) {
    requestId = crypto.randomUUID();
    rollbackRequests.set(proposal.id, requestId);
  }
  const input = { requestId, policyRevision: policy.revision };
  return run(async () => {
    await api.appDelivery.followUp(props.serverId, id, proposal.id, 'rollback', input);
    await load(id);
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

function displayTime(time: string) {
  return new Date(time).toLocaleString();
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
      <Button
        v-if="canConfigure && featureFlags.github && !showSetup"
        variant="outline"
        :disabled="busy"
        @click="showSetup = true"
        >Set up CI/CD</Button
      >
      <AppDeliverySetup
        v-if="canConfigure && featureFlags.github && showSetup"
        :key="serverId + '/' + appId"
        :server-id="serverId"
        :app-id="appId"
        :policy="delivery.policy"
        :saving="busy"
        @save="saveSetup"
        @close="showSetup = false"
      />
      <form
        v-if="canConfigure && !showSetup"
        class="space-y-3 rounded border p-3"
        @submit.prevent="saveSettings"
      >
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
        <label class="block text-sm">
          Environment
          <Input
            v-model.trim="settings.environment"
            placeholder="Production"
            maxlength="48"
            :disabled="busy"
          />
        </label>
        <label class="flex items-center gap-2 text-sm">
          <input v-model="settings.requireSecondReviewer" type="checkbox" :disabled="busy" />
          Require a second reviewer
        </label>
        <label class="flex items-center gap-2 text-sm">
          <input v-model="settings.requireHealth" type="checkbox" :disabled="busy" />
          Require a passing container health check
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
        <label v-if="workflowEnabled" class="flex items-center gap-2 text-sm">
          <input v-model="settings.requireAttestation" type="checkbox" :disabled="busy" />
          Require a signed GitHub build attestation
        </label>
        <p v-if="workflowEnabled && settings.requireAttestation" class="text-sm text-muted-foreground">
          The destination needs an authenticated GitHub CLI and access to the image registry.
        </p>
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
        v-if="canConfigure && workflowEnabled && workflowTarget?.repository.startsWith('ghcr.io/')"
        :key="workflowTarget.target + ':' + delivery.pipeline.revision"
        :draft="delivery.pipeline"
        :busy="busy"
        v-bind="workflowTarget"
        @save="savePipeline"
      />
      <template v-if="featureFlags.github && workflowTarget">
        <Button variant="outline" :aria-expanded="showActivity" @click="showActivity = !showActivity">
          {{ showActivity ? 'Hide pipeline activity' : 'Show pipeline activity' }}
        </Button>
        <AppPipelineGitHub
          v-if="showActivity"
          :key="workflowTarget.target"
          :server-id="serverId"
          :repo="delivery.policy.github.repository"
          :repository-id="delivery.policy.github.repositoryId"
          :branch="workflowTarget.branch"
          :workflow="workflowTarget.workflow"
          :draft="savedWorkflow"
          :can-draft="canConfigure && workflowTarget.repository.startsWith('ghcr.io/')"
          :proposals="delivery.proposals"
          @refresh-proposals="refreshProposals"
          @import-workflow="importWorkflow"
        />
      </template>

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
        <p v-if="proposal.environment || proposal.sourceKind" class="text-sm text-muted-foreground">
          {{
            [proposal.environment, proposal.sourceKind ? proposal.sourceKind + ' proposal' : '']
              .filter(Boolean)
              .join(' · ')
          }}
        </p>
        <p v-if="proposal.requireHealth || proposal.requireAttestation" class="text-sm text-muted-foreground">
          {{
            [
              proposal.requireHealth && 'Health check required',
              proposal.requireAttestation && 'Signed build attestation required',
            ]
              .filter(Boolean)
              .join(' · ')
          }}
        </p>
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
          <Button
            v-if="
              proposal.rollout.finishedAt && proposal.rollout.verifiedAt && proposal.rollout.exitCode === 0
            "
            variant="outline"
            :aria-expanded="promotion === proposal.id"
            @click="promotion = promotion === proposal.id ? '' : proposal.id"
            >Promote image</Button
          >
          <Button
            v-if="
              proposal.rollout.finishedAt &&
              proposal.rollout.verifiedAt &&
              canSubmit &&
              can('deployments.rollback', serverId)
            "
            variant="outline"
            :disabled="busy"
            @click="proposeRollback(proposal)"
            >Propose rollback</Button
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
        <AppReleasePromotion
          v-if="promotion === proposal.id"
          :key="proposal.id"
          :server-id="serverId"
          :app-id="appId"
          :proposal="proposal"
        />
        <details class="text-sm">
          <summary class="cursor-pointer text-muted-foreground">Release history</summary>
          <ol class="mt-2 space-y-1">
            <li v-if="proposal.createdAt">Submitted {{ displayTime(proposal.createdAt) }}</li>
            <li v-if="proposal.approvedAt">Approved {{ displayTime(proposal.approvedAt) }}</li>
            <li v-if="proposal.rollout?.createdAt">
              Rollout requested {{ displayTime(proposal.rollout.createdAt) }} by
              {{ delivery.userNames[proposal.rollout.actorId] || proposal.rollout.actorId }}
            </li>
            <li v-if="proposal.rollout?.finishedAt">
              {{ rolloutStatus(proposal.rollout) }} · {{ displayTime(proposal.rollout.finishedAt) }}
            </li>
          </ol>
        </details>
      </article>
    </template>
  </section>
</template>
