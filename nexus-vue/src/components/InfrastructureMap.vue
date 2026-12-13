<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { api, type InfrastructureMap } from '@/lib/api';
import { can, verifySession } from '@/lib/auth';
import Button from './ui/Button.vue';

const props = defineProps<{ serverId: string; resourceId: string }>();
const depth = ref(3);
const addresses = ref(false);
const proxmox = ref(false);
const result = ref<InfrastructureMap>();
const busy = ref(false);
const error = ref('');
let request = 0;

const allowed = (id: string, exportReport = false) =>
  can('inventory.read', id) && can('servers.read', id) && (!exportReport || can('inventory.export', id));
const visible = computed(() => result.value?.resources.every(({ serverId }) => allowed(serverId)));
const labels = computed(() => new Map(result.value?.resources.map((item) => [item.id, item.displayName])));
const withholdExports = computed(() =>
  result.value?.resources.some(({ serverId }) => !allowed(serverId, true)),
);

function clear() {
  request++;
  result.value = undefined;
  error.value = '';
  busy.value = false;
}

async function build(exportReport = false) {
  if (busy.value || !allowed(props.serverId, exportReport)) return;
  const version = ++request;
  busy.value = true;
  error.value = '';
  try {
    if (!(await verifySession()) || version !== request || !allowed(props.serverId, exportReport)) return;
    const map = await api.inventory.map(
      props.serverId,
      props.resourceId,
      depth.value,
      addresses.value,
      exportReport,
      proxmox.value,
    );
    if (version !== request || !map.resources.every(({ serverId }) => allowed(serverId, exportReport)))
      return;
    if (!exportReport) {
      result.value = map;
      return;
    }
    if (map.markdown) {
      const file = URL.createObjectURL(new Blob([map.markdown], { type: 'text/markdown' }));
      const link = document.createElement('a');
      link.href = file;
      link.download = 'infrastructure-map.md';
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(file), 1000);
    }
  } catch (cause) {
    if (version === request) {
      result.value = undefined;
      error.value = cause instanceof Error ? cause.message : 'Map unavailable.';
    }
  } finally {
    if (version === request) busy.value = false;
  }
}
watch([depth, addresses, proxmox], clear);
watch(
  visible,
  (allowed) => {
    if (allowed === false) clear();
  },
  { flush: 'sync' },
);
onUnmounted(clear);
</script>

<template>
  <details class="space-y-3 rounded-md border p-3">
    <summary class="cursor-pointer font-medium">Infrastructure map</summary>
    <p class="text-sm text-muted-foreground">
      Follow recorded connections from this resource. The map uses the latest inventory snapshots.
    </p>
    <form class="flex flex-wrap items-end gap-3" @submit.prevent="build()">
      <label class="text-sm">
        Relationship hops
        <select v-model.number="depth" class="block rounded border bg-background p-2" :disabled="busy">
          <option v-for="hops in 5" :key="hops" :value="hops">{{ hops }}</option>
        </select>
      </label>
      <label class="flex items-center gap-2 text-sm">
        <input v-model="addresses" type="checkbox" :disabled="busy" /> Include cross-host address matches
      </label>
      <label class="flex items-center gap-2 text-sm">
        <input v-model="proxmox" type="checkbox" :disabled="busy" /> Include Proxmox guest matches
      </label>
      <Button type="submit" :disabled="busy">Build map</Button>
    </form>
    <p v-if="error" class="text-sm text-destructive" role="alert">{{ error }}</p>
    <template v-if="result && visible">
      <p class="text-sm" role="status">
        {{ result.resources.length }} {{ result.resources.length === 1 ? 'resource' : 'resources' }} ·
        {{ result.links.length }} {{ result.links.length === 1 ? 'connection' : 'connections' }}
      </p>
      <p v-if="result.limited || result.addressLimited" class="text-sm text-muted-foreground">
        The map reached its size limit. Some connections may be absent.
      </p>
      <p v-if="result.links.some((link) => link.addressOnly)" class="text-sm text-muted-foreground">
        Address matches are candidates. They do not verify reachability.
      </p>
      <p v-if="result.links.some((link) => link.proxmoxMatch)" class="text-sm text-muted-foreground">
        These guests share a Proxmox UID and registration time. Review each connection's record.
      </p>
      <ul class="max-h-64 space-y-1 overflow-y-auto text-sm" aria-label="Mapped resources">
        <li v-for="item in result.resources" :key="item.id">
          {{ item.displayName }} · {{ item.serverName }} · {{ item.kind }} · {{ item.dataState }}
        </li>
      </ul>
      <ul class="max-h-64 space-y-1 overflow-y-auto text-sm" aria-label="Mapped connections">
        <li v-for="link in result.links" :key="`${link.from}:${link.to}:${link.kind}:${link.source}`">
          {{ labels.get(link.from) }} → {{ labels.get(link.to) }} ·
          {{ link.proxmoxMatch ? 'Proxmox guest match' : link.kind.replaceAll('_', ' ') }} ·
          {{ link.state }}
        </li>
      </ul>
      <Button v-if="allowed(serverId, true)" variant="outline" :disabled="busy" @click="build(true)">
        Download report
      </Button>
      <p v-if="withholdExports && allowed(serverId, true)" class="text-sm text-muted-foreground">
        The report includes hosts you can export.
      </p>
    </template>
  </details>
</template>
