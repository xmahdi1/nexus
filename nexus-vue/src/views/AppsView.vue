<script setup lang="ts">
import { computed, ref } from 'vue';
import { can } from '@/lib/auth';
import { toolEnabled } from '@/lib/tool-preferences';
import { canReadApps } from '@/lib/workspace-access';
import { useWorkspaceServer } from '@/composables/useWorkspaceServer';
import AppLayout from '@/components/AppLayout.vue';
import AppsTab from '@/components/AppsTab.vue';
import AppDeploymentProposals from '@/components/AppDeploymentProposals.vue';
import Button from '@/components/ui/Button.vue';

const catalog = computed(() => can('templates.read') && can('compose.read'));
const { choices, selected, unavailable, error, load } = useWorkspaceServer(canReadApps);
const showProposals = ref(false);
const liveApps = computed(() => !!selected.value && can('secrets.use', selected.value));
const review = computed(() => !!selected.value && (showProposals.value || !liveApps.value));
</script>

<template>
  <AppLayout>
    <div class="mx-auto max-w-6xl space-y-5">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <h1 class="text-2xl font-semibold">Apps</h1>
        <Button v-if="toolEnabled('apps')" variant="outline" @click="load">Refresh servers</Button>
      </div>
      <p v-if="!toolEnabled('apps')">Enable Apps in Settings → Tools.</p>
      <template v-else>
        <p v-if="error" role="alert">{{ error }}</p>
        <label v-if="choices.length || unavailable" class="block text-sm">
          Server
          <select v-model="selected" class="block w-full rounded border bg-background p-2">
            <option value="" disabled>Choose a server</option>
            <option v-for="server in choices" :key="server.id" :value="server.id">{{ server.name }}</option>
          </select>
        </label>
        <p v-if="unavailable" role="status">Apps are unavailable for that server.</p>
        <p v-else-if="!selected" class="text-sm text-muted-foreground">
          Add an accessible server to manage deployments.
        </p>
        <div v-if="selected && liveApps" class="flex flex-wrap gap-2">
          <Button variant="outline" :aria-pressed="!review" @click="showProposals = false"
            >Applications</Button
          >
          <Button variant="outline" :aria-pressed="review" @click="showProposals = true">
            Deployment proposals
          </Button>
        </div>
        <AppDeploymentProposals v-if="review" :key="selected" :server-id="selected" />
        <AppsTab v-else-if="catalog || liveApps" :key="selected" :server-id="selected" :catalog="catalog" />
      </template>
    </div>
  </AppLayout>
</template>
