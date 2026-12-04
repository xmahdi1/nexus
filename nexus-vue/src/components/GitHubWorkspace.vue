<script setup lang="ts">
import { computed, defineAsyncComponent, onMounted, onUnmounted, ref } from 'vue';
const GitHubOrganizations = defineAsyncComponent(() => import('@/components/GitHubOrganizations.vue'));
import { api, type Server } from '@/lib/api';
import { can, canAny } from '@/lib/auth';
import { toolEnabled } from '@/lib/tool-preferences';
import GitHubConnectionPanel from '@/components/GitHubConnectionPanel.vue';
const servers = ref<Server[]>([]);
const selection = ref<string | null>(null);
const error = ref('');
const shared = computed(() => can('github.actions.read') || can('github.organizations.read'));
const choices = computed(() =>
  servers.value.filter(
    (server) =>
      can('servers.read', server.id) &&
      (can('github.actions.read', server.id) || can('github.organizations.read', server.id)),
  ),
);
const selected = computed({
  get() {
    if (selection.value && choices.value.some((server) => server.id === selection.value))
      return selection.value;
    return shared.value ? '' : null;
  },
  set(scope: string | null) {
    selection.value = scope;
  },
});
let alive = true;
onMounted(async () => {
  if (!canAny('servers.read')) return;
  try {
    const available = await api.servers.list();
    if (alive) servers.value = available;
  } catch (e) {
    if (alive) error.value = e instanceof Error ? e.message : 'Server scopes unavailable.';
  }
});
onUnmounted(() => {
  alive = false;
});
</script>
<template>
  <section aria-label="GitHub Actions" class="border rounded-lg p-4 space-y-3">
    <h2 class="font-semibold">GitHub Actions</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <label v-if="choices.length" class="block text-sm"
      >Access scope<select
        v-model="selected"
        aria-label="GitHub permission scope"
        class="block border rounded p-2 w-full bg-background"
      >
        <option v-if="!shared" :value="null" disabled>Choose a server scope</option>
        <option v-if="shared" value="">Shared connections</option>
        <option v-for="server in choices" :key="server.id" :value="server.id">
          {{ server.name }}
        </option>
      </select></label
    ><GitHubConnectionPanel
      v-if="selected !== null && can('github.actions.read', selected)"
      :key="'repositories-' + selected"
      :server-id="selected"
    />
    <GitHubOrganizations
      v-if="toolEnabled('runners') && selected !== null && can('github.organizations.read', selected)"
      :key="'org-' + selected"
      :server-id="selected"
    />
  </section>
</template>
