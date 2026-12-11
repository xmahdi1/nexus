<script setup lang="ts">
import { onMounted, ref, watch } from 'vue';
import { api, type AppDelivery, type DeploymentProposal, type Server } from '@/lib/api';
import { can } from '@/lib/auth';
import Button from '@/components/ui/Button.vue';

const props = defineProps<{ serverId: string; appId: string; proposal: DeploymentProposal }>();
const servers = ref<Server[]>([]);
const targetServer = ref('');
const apps = ref<{ id: string; name: string }[]>([]);
const targetApp = ref('');
const target = ref<AppDelivery>();
const busy = ref(false);
const error = ref('');
const submitted = ref(false);
let requestID = '';

async function run(action: () => Promise<void>) {
  busy.value = true;
  error.value = '';
  try {
    await action();
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Promotion is unavailable.';
  } finally {
    busy.value = false;
  }
}
onMounted(() =>
  run(async () => {
    servers.value = (await api.servers.list()).filter((row) =>
      ['servers.read', 'deployments.read', 'deployments.execute'].every((p) => can(p, row.id)),
    );
  }),
);
watch(targetServer, (server) => {
  apps.value = [];
  targetApp.value = '';
  target.value = undefined;
  if (server)
    void run(async () => {
      apps.value = (await api.appDelivery.apps(server)).filter((row) => row.id !== props.appId);
    });
});
watch(targetApp, (app) => {
  target.value = undefined;
  requestID = '';
  submitted.value = false;
  if (app)
    void run(async () => {
      target.value = await api.appDelivery.get(targetServer.value, app);
    });
});
function promote() {
  const policy = target.value?.policy;
  if (!policy?.revision || submitted.value || busy.value) return;
  requestID ||= crypto.randomUUID();
  return run(async () => {
    await api.appDelivery.followUp(props.serverId, props.appId, props.proposal.id, 'promote', {
      requestId: requestID,
      policyRevision: policy.revision,
      targetServer: targetServer.value,
      targetApp: targetApp.value,
    });
    submitted.value = true;
  });
}
</script>

<template>
  <form class="space-y-2 rounded border p-3" @submit.prevent="promote">
    <p class="text-sm break-all">
      Promote <code>{{ proposal.image }}</code> for approval on another app.
    </p>
    <div class="grid gap-2 sm:grid-cols-2">
      <label class="block text-sm">
        Destination server
        <select v-model="targetServer" :disabled="busy" class="block w-full rounded border bg-background p-2">
          <option value="" disabled>Choose a server</option>
          <option v-for="row in servers" :key="row.id" :value="row.id">{{ row.name }}</option>
        </select>
      </label>
      <label class="block text-sm">
        Destination app
        <select
          v-model="targetApp"
          :disabled="busy || !targetServer"
          class="block w-full rounded border bg-background p-2"
        >
          <option value="" disabled>Choose an app</option>
          <option v-for="row in apps" :key="row.id" :value="row.id">{{ row.name }}</option>
        </select>
      </label>
    </div>
    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <p v-if="target?.policy.environment" class="text-sm">Environment {{ target.policy.environment }}</p>
    <p
      v-if="target && !proposal.image.startsWith(target.policy.repository + '@')"
      class="text-sm text-muted-foreground"
    >
      The destination must use the same image repository.
    </p>
    <p v-if="submitted" role="status" class="text-sm">
      Promotion proposal saved. Open the destination app to review it.
    </p>
    <Button
      v-else
      type="submit"
      :disabled="
        busy ||
        !target?.policy.revision ||
        !!target?.needsRevision ||
        !proposal.image.startsWith(target.policy.repository + '@')
      "
      >Submit promotion proposal</Button
    >
  </form>
</template>
