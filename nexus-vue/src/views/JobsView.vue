<script setup lang="ts">
import { computed } from 'vue';
import { useRoute } from 'vue-router';
import { can } from '@/lib/auth';
import { featureFlags } from '@/lib/features';
import { toolEnabled } from '@/lib/tool-preferences';
import { canReadCron } from '@/lib/workspace-access';
import { useWorkspaceServer } from '@/composables/useWorkspaceServer';
import AppLayout from '@/components/AppLayout.vue';
import Button from '@/components/ui/Button.vue';
import CronTab from '@/components/CronTab.vue';
import OperationsTab from '@/components/OperationsTab.vue';
import ScheduledTasksTab from '@/components/ScheduledTasksTab.vue';

const route = useRoute();
const showOperations = computed(() => featureFlags.value.operationSupervision && toolEnabled('operations'));
const showTasks = computed(() => toolEnabled('tasks'));
const { choices, selected, unavailable, error, load } = useWorkspaceServer(
  (id) =>
    can('jobs.read', id) &&
    (showOperations.value || (showTasks.value && can('logs.read', id)) || canReadCron(id)),
);
const operation = computed(() => {
  const id = route.query.operation;
  return selected.value === route.query.server && typeof id === 'string' && /^[a-f0-9]{32}$/.test(id)
    ? id
    : undefined;
});
</script>

<template>
  <AppLayout>
    <div class="mx-auto max-w-6xl space-y-5">
      <div class="flex flex-wrap items-start justify-between gap-3">
        <h1 class="text-2xl font-semibold">Jobs</h1>
        <Button variant="outline" @click="load">Refresh servers</Button>
      </div>
      <p v-if="error" role="alert">{{ error }}</p>
      <label class="block text-sm">
        Server
        <select v-model="selected" class="block w-full rounded border bg-background p-2">
          <option value="" disabled>Choose a server</option>
          <option v-for="server in choices" :key="server.id" :value="server.id">{{ server.name }}</option>
        </select>
      </label>
      <p v-if="unavailable" role="status">Jobs are unavailable for that server.</p>
      <p v-else-if="!choices.length && !error" class="text-sm text-muted-foreground">
        No servers with job access.
      </p>
      <div v-if="selected" :key="selected" class="space-y-5">
        <section v-if="showOperations" class="space-y-3 rounded-lg border p-4">
          <OperationsTab :server-id="selected" :selected-id="operation" :enabled="showOperations" />
        </section>
        <section v-if="showTasks && can('logs.read', selected)" class="space-y-3 rounded-lg border p-4">
          <ScheduledTasksTab :server-id="selected" />
        </section>
        <section v-if="canReadCron(selected)" class="space-y-3 rounded-lg border p-4">
          <CronTab :server-id="selected" />
        </section>
      </div>
    </div>
  </AppLayout>
</template>
