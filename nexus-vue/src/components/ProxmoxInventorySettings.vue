<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { api, type ProxmoxInventoryProfile } from '@/lib/api';
import { can } from '@/lib/auth';
import Button from './ui/Button.vue';

const props = defineProps<{ serverId: string }>();
const emit = defineEmits<{ saved: [] }>();
const allowed = computed(() =>
  ['inventory.read', 'inventory.edit', 'inventory.discover', 'secrets.use', 'secrets.rotate'].every((p) =>
    can(p, props.serverId),
  ),
);
const open = ref(false);
const busy = ref(false);
const error = ref('');
const profile = ref<ProxmoxInventoryProfile>();
const cluster = ref(false);
const guestTopology = ref(false);
const guestSnapshots = ref(false);
const node = ref('');
const tlsName = ref('');
const customCA = ref(false);
const caPem = ref('');
const tokenId = ref('');
const secret = ref('');
let request = 0;

function close() {
  request++;
  open.value = false;
  busy.value = false;
  profile.value = undefined;
  error.value = '';
  secret.value = '';
  tokenId.value = '';
  caPem.value = '';
}
function accept(value: ProxmoxInventoryProfile) {
  profile.value = value;
  cluster.value = value.cluster;
  guestTopology.value = value.guestTopology;
  guestSnapshots.value = value.guestSnapshots;
  node.value = value.node ?? '';
  tlsName.value = value.tlsName ?? '';
  customCA.value = value.customCa;
  caPem.value = '';
  tokenId.value = '';
}
async function run(action: 'load' | 'save' | 'disconnect') {
  if (!allowed.value || busy.value) return;
  if (action === 'disconnect' && !window.confirm('Stop collecting Proxmox inventory from this connection?'))
    return;
  const server = props.serverId;
  const version = ++request;
  open.value = true;
  busy.value = true;
  error.value = '';
  try {
    let result: ProxmoxInventoryProfile;
    if (action === 'save') {
      const input = {
        cluster: cluster.value,
        guestTopology: guestTopology.value,
        guestSnapshots: guestSnapshots.value,
        node: cluster.value ? '' : node.value.trim(),
        tlsName: tlsName.value.trim(),
        keepCa: customCA.value && !caPem.value.trim(),
        caPem: caPem.value.trim(),
        tokenId: tokenId.value.trim(),
        secret: secret.value.trim(),
        revision: profile.value?.revision,
      };
      secret.value = '';
      result = await api.inventory.saveProxmox(server, input);
    } else if (action === 'disconnect' && profile.value?.revision) {
      result = await api.inventory.removeProxmox(server, profile.value.revision);
    } else {
      result = await api.inventory.proxmox(server);
    }
    if (version !== request || !allowed.value) return;
    accept(result);
    if (action !== 'load') emit('saved');
  } catch (cause) {
    if (version === request && allowed.value)
      error.value = cause instanceof Error ? cause.message : 'Proxmox settings unavailable.';
  } finally {
    if (version === request) busy.value = false;
  }
}
watch([() => props.serverId, allowed], close, { flush: 'sync' });
onUnmounted(close);
</script>

<template>
  <section v-if="allowed" aria-label="Proxmox collection" class="space-y-3 rounded-md border p-3">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <h3 class="font-medium">Proxmox</h3>
      <Button v-if="!open" variant="outline" @click="run('load')">Proxmox settings</Button>
      <Button v-else variant="outline" @click="close">Close settings</Button>
    </div>
    <p v-if="open && error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <Button v-if="open && error && !profile" variant="outline" @click="run('load')">Reload settings</Button>
    <form v-if="open && profile" class="space-y-3" @submit.prevent="run('save')">
      <p class="text-sm text-muted-foreground">
        Use a read-only Proxmox token. Anyone with inventory access to this host can see the collected data.
      </p>
      <fieldset :disabled="busy" class="space-y-3">
        <label class="flex items-center gap-2 text-sm">
          <input v-model="cluster" type="checkbox" /> Include other nodes in this Proxmox cluster
        </label>
        <label class="flex items-center gap-2 text-sm">
          <input v-model="guestTopology" type="checkbox" /> Include guest bridges and storage
        </label>
        <label class="flex items-center gap-2 text-sm">
          <input v-model="guestSnapshots" type="checkbox" /> Include guest snapshots
        </label>
        <div class="grid gap-3 md:grid-cols-2">
          <label v-if="!cluster" class="text-sm">
            Node name
            <input
              v-model="node"
              class="block w-full rounded border bg-background p-2"
              maxlength="63"
              required
            />
          </label>
          <label class="text-sm">
            Name on the TLS certificate
            <input
              v-model="tlsName"
              class="block w-full rounded border bg-background p-2"
              maxlength="253"
              required
            />
          </label>
          <label class="text-sm">
            API token ID
            <input
              v-model="tokenId"
              class="block w-full rounded border bg-background p-2"
              autocomplete="off"
              placeholder="nexus@pve!inventory"
              maxlength="162"
              required
            />
          </label>
          <label class="text-sm">
            API token secret
            <input
              v-model="secret"
              class="block w-full rounded border bg-background p-2"
              type="password"
              autocomplete="new-password"
              maxlength="36"
              required
            />
          </label>
        </div>
        <label v-if="profile.customCa" class="flex items-center gap-2 text-sm">
          <input v-model="customCA" type="checkbox" /> Keep the saved CA certificate
        </label>
        <label v-if="!customCA" class="block text-sm">
          CA certificate (optional if publicly trusted)
          <textarea
            v-model="caPem"
            rows="3"
            maxlength="24576"
            class="block w-full rounded border bg-background p-2"
          />
        </label>
        <div class="flex flex-wrap gap-2">
          <Button type="submit">{{ profile.configured ? 'Update connection' : 'Save connection' }}</Button>
          <Button v-if="profile.configured" type="button" variant="outline" @click="run('disconnect')">
            Disconnect
          </Button>
        </div>
      </fieldset>
    </form>
  </section>
</template>
