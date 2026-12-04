<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { api, type Server } from '@/lib/api';
import { can, canAny, verifySession } from '@/lib/auth';
import { featureFlags } from '@/lib/features';
import { toolEnabled } from '@/lib/tool-preferences';
import AppLayout from '@/components/AppLayout.vue';
import InventoryTab from '@/components/InventoryTab.vue';
import Button from '@/components/ui/Button.vue';

const route = useRoute(),
  router = useRouter();
const servers = ref<Server[]>([]);
const groups = ref<Awaited<ReturnType<typeof api.access.groups>>>([]);
const error = ref(''),
  loading = ref(false);
let alive = true,
  generation = 0,
  timer: ReturnType<typeof setInterval> | undefined;
const allowed = (id: string) => can('servers.read', id) && can('inventory.read', id);
const enabled = computed(() => featureFlags.value.inventory && toolEnabled('inventory'));
const selected = computed(() => (typeof route.query.server === 'string' ? route.query.server : ''));
const groupId = computed(() => (typeof route.query.group === 'string' ? route.query.group : ''));
const visibleServers = computed(() => servers.value.filter((server) => allowed(server.id)));
// Group metadata retains its existing global permission; selecting a group
// never grants access to its other members or reveals their count.
const visibleGroups = computed(() =>
  can('groups.read')
    ? groups.value
        .map((group) => ({
          ...group,
          serverIds: group.serverIds.filter((id) => visibleServers.value.some((server) => server.id === id)),
        }))
        .filter((group) => group.serverIds.length)
    : [],
);
const choices = computed(() => {
  if (!groupId.value) return visibleServers.value;
  const group = visibleGroups.value.find((group) => group.id === groupId.value);
  return visibleServers.value.filter((server) => group?.serverIds.includes(server.id));
});
const focused = computed(() => choices.value.find((server) => server.id === selected.value));

function clear() {
  generation++;
  servers.value = [];
  groups.value = [];
  loading.value = false;
}
function filter(server: string, group = groupId.value) {
  void router.replace({
    path: '/inventory',
    query: { ...(group ? { group } : {}), ...(server ? { server } : {}) },
  });
}
async function load() {
  if (loading.value) return;
  const ticket = ++generation;
  loading.value = true;
  error.value = '';
  try {
    if (!(await verifySession())) throw new Error('Sign in again.');
    await api.features();
    if (!alive || ticket !== generation || !enabled.value) return;
    if (!canAny('servers.read') || !canAny('inventory.read'))
      throw new Error('Inventory access is unavailable.');
    const [nextServers, nextGroups] = await Promise.all([
      api.servers.list(),
      can('groups.read') ? api.access.groups() : Promise.resolve([]),
    ]);
    if (!alive || ticket !== generation || !enabled.value) return;
    servers.value = nextServers.filter((server) => allowed(server.id));
    groups.value = can('groups.read') ? nextGroups : [];
  } catch (cause) {
    if (alive && ticket === generation) {
      clear();
      error.value = cause instanceof Error ? cause.message : 'Inventory unavailable.';
    }
  } finally {
    if (alive && ticket === generation) loading.value = false;
  }
}
watch(
  () => servers.value.some((server) => !allowed(server.id)),
  (revoked) => {
    if (revoked) {
      generation++;
      servers.value = servers.value.filter((server) => allowed(server.id));
      loading.value = false;
    }
  },
  { flush: 'sync' },
);
watch(
  enabled,
  (value) => {
    if (!value) clear();
  },
  { flush: 'sync' },
);
watch(
  () => [canAny('inventory.read'), canAny('servers.read'), can('groups.read')],
  (now, before) => {
    if (now.some((value, index) => !value && before[index])) clear();
  },
  { flush: 'sync' },
);
onMounted(() => {
  void load();
  timer = setInterval(() => {
    void load();
  }, 30_000);
});
onUnmounted(() => {
  alive = false;
  clear();
  if (timer) clearInterval(timer);
});
</script>

<template>
  <AppLayout>
    <div class="max-w-7xl mx-auto space-y-5">
      <div class="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 class="text-2xl font-semibold">Inventory</h1>
          <p class="text-sm text-muted-foreground">
            Collection settings, discovered resources and reports across your servers.
          </p>
        </div>
        <Button variant="outline" :disabled="loading" @click="load">Refresh servers</Button>
      </div>
      <p v-if="error" role="alert">{{ error }}</p>
      <p v-if="!enabled">Enable Inventory in Settings → Tools to open this workspace.</p>
      <template v-else>
        <div class="grid gap-3 sm:grid-cols-2">
          <label v-if="visibleGroups.length" class="text-sm"
            >Server group
            <select
              :value="groupId"
              aria-label="Inventory group"
              class="block w-full border rounded p-2 bg-background"
              @change="filter('', ($event.target as HTMLSelectElement).value)"
            >
              <option value="">All accessible servers</option>
              <option v-for="group in visibleGroups" :key="group.id" :value="group.id">
                {{ group.name }}
              </option>
            </select>
          </label>
          <label class="text-sm"
            >Server
            <select
              :value="selected"
              aria-label="Inventory server"
              class="block w-full border rounded p-2 bg-background"
              @change="filter(($event.target as HTMLSelectElement).value)"
            >
              <option value="">Choose a server</option>
              <option v-for="server in choices" :key="server.id" :value="server.id">{{ server.name }}</option>
            </select>
          </label>
        </div>
        <div class="flex flex-wrap gap-4 text-sm">
          <RouterLink to="/explorer" class="underline">Explore all resources</RouterLink>
          <RouterLink to="/search" class="underline">Search inventory</RouterLink>
        </div>
        <template v-if="focused">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <h2 class="font-semibold">{{ focused.name }}</h2>
            <RouterLink :to="'/servers/' + encodeURIComponent(focused.id)" class="text-sm underline"
              >Open server</RouterLink
            >
          </div>
          <InventoryTab :key="focused.id" :server-id="focused.id" />
        </template>
        <p v-else-if="!loading" class="text-sm text-muted-foreground">
          Choose an accessible server to view its observations and collection settings.
        </p>
      </template>
    </div>
  </AppLayout>
</template>
