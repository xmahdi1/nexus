<script setup lang="ts">
import { computed } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { canReadFirewall, canReadProxy } from '@/lib/workspace-access';
import { useWorkspaceServer } from '@/composables/useWorkspaceServer';
import AppLayout from '@/components/AppLayout.vue';
import Button from '@/components/ui/Button.vue';
import FirewallTab from '@/components/FirewallTab.vue';
import ProxyTab from '@/components/ProxyTab.vue';

const route = useRoute();
const router = useRouter();
const { choices, selected, unavailable, error, load } = useWorkspaceServer(
  (id) => canReadProxy(id) || canReadFirewall(id),
);
const target = computed(() => {
  const port = route.query.port;
  if (!selected.value || route.query.server !== selected.value) return undefined;
  if (typeof port !== 'string' || !/^[1-9]\d{0,4}$/.test(port) || Number(port) > 65535) return undefined;
  return `localhost:${port}`;
});

function clearPort() {
  void router.replace({ query: { ...route.query, port: undefined } });
}
</script>

<template>
  <AppLayout>
    <div class="mx-auto max-w-6xl space-y-5">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <h1 class="text-2xl font-semibold">Networking</h1>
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
      <p v-if="unavailable" role="status">Networking is unavailable for that server.</p>
      <p v-else-if="!choices.length && !error" class="text-sm text-muted-foreground">
        No servers with proxy or firewall access.
      </p>
      <div v-if="selected" :key="selected" class="space-y-5">
        <section v-if="canReadProxy(selected)" aria-label="Proxy and certificates">
          <ProxyTab :server-id="selected" :prefill-target="target" @prefill-consumed="clearPort" />
        </section>
        <section v-if="canReadFirewall(selected)" aria-label="Firewall">
          <FirewallTab :server-id="selected" />
        </section>
      </div>
    </div>
  </AppLayout>
</template>
