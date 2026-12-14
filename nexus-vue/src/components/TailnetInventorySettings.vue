<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { api, type TailnetProfile, type TailnetProvider } from '@/lib/api';
import { can } from '@/lib/auth';
import Button from './ui/Button.vue';

const props = defineProps<{ serverId: string; provider: TailnetProvider }>();
const emit = defineEmits<{ saved: [] }>();
const cloud = computed(() => props.provider === 'tailscale');
const name = computed(() => (cloud.value ? 'Tailscale' : 'Headscale'));
const allowed = computed(() =>
  [
    'servers.read',
    'inventory.read',
    'inventory.edit',
    'inventory.discover',
    'secrets.use',
    'secrets.rotate',
  ].every((permission) => can(permission, props.serverId)),
);
const open = ref(false);
const busy = ref(false);
const error = ref('');
const profile = ref<TailnetProfile>();
const tailnet = ref('');
const clientId = ref('');
const address = ref('');
const port = ref(443);
const tlsName = ref('');
const caPem = ref('');
const credential = ref('');
let version = 0;

function close() {
  version++;
  open.value = false;
  busy.value = false;
  profile.value = undefined;
  error.value = '';
  credential.value = '';
  caPem.value = '';
  clientId.value = '';
  tailnet.value = '';
  address.value = '';
  tlsName.value = '';
}

async function run(action: 'load' | 'save' | 'disconnect') {
  if (!allowed.value || busy.value) return;
  if (action === 'disconnect' && !window.confirm(`Stop collecting ${name.value} devices through this host?`))
    return;
  const request = ++version;
  const { serverId, provider } = props;
  const revision = profile.value?.revision ?? '';
  const current = () =>
    request === version && allowed.value && serverId === props.serverId && provider === props.provider;
  open.value = true;
  busy.value = true;
  error.value = '';
  try {
    let next: TailnetProfile;
    if (action === 'save') {
      const settings = cloud.value
        ? { tailnet: tailnet.value.trim(), clientId: clientId.value.trim() }
        : {
            address: address.value.trim(),
            port: port.value,
            tlsName: tlsName.value.trim(),
            caPem: caPem.value.trim(),
            keepCa: !!profile.value?.customCa && !caPem.value.trim(),
          };
      const pending = api.inventory.saveTailnet(serverId, provider, {
        revision,
        credential: credential.value,
        ...settings,
      });
      credential.value = '';
      next = await pending;
    } else if (action === 'disconnect') {
      next = await api.inventory.removeTailnet(serverId, provider, revision);
    } else {
      next = await api.inventory.tailnet(serverId, provider);
    }
    if (!current()) return;
    profile.value = next;
    tailnet.value = next.tailnet;
    clientId.value = next.clientId;
    address.value = next.address;
    port.value = next.port || 443;
    tlsName.value = next.tlsName;
    caPem.value = '';
    if (action !== 'load') emit('saved');
  } catch (cause) {
    if (current())
      error.value = cause instanceof Error ? cause.message : `${name.value} settings unavailable.`;
  } finally {
    if (current()) {
      busy.value = false;
      credential.value = '';
    }
  }
}

watch([allowed, () => props.serverId, () => props.provider], close, { flush: 'sync' });
onUnmounted(close);
</script>

<template>
  <section v-if="allowed" :aria-label="`${name} collection`" class="space-y-3 rounded-md border p-3">
    <div class="flex items-center justify-between gap-2">
      <h3 class="font-medium">{{ name }}</h3>
      <Button v-if="!open" variant="outline" @click="run('load')">{{ name }} settings</Button>
      <Button v-else variant="outline" @click="close">Close {{ name }} settings</Button>
    </div>
    <p v-if="open && error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <Button v-if="open && error" variant="outline" :disabled="busy" @click="run('load')"
      >Reload {{ name }} settings</Button
    >
    <form v-if="open && profile" class="space-y-3" @submit.prevent="run('save')">
      <p class="text-sm text-muted-foreground">
        Nexus reads devices through this SSH host. Verify its host key before running discovery.
        {{
          cloud
            ? 'Use an OAuth client with Devices Read access.'
            : 'Use a Headscale API key and a verified HTTPS endpoint.'
        }}
      </p>
      <fieldset :disabled="busy" class="grid gap-3 md:grid-cols-2">
        <template v-if="cloud">
          <label class="space-y-1 text-sm">
            Tailnet name or ID
            <input
              v-model="tailnet"
              required
              maxlength="253"
              autocomplete="off"
              class="w-full rounded-md border bg-background px-2 py-1"
            />
          </label>
          <label class="space-y-1 text-sm">
            OAuth client ID
            <input
              v-model="clientId"
              required
              maxlength="128"
              autocomplete="off"
              class="w-full rounded-md border bg-background px-2 py-1"
            />
          </label>
        </template>
        <template v-else>
          <label class="space-y-1 text-sm">
            Headscale IP address
            <input
              v-model="address"
              required
              maxlength="64"
              autocomplete="off"
              class="w-full rounded-md border bg-background px-2 py-1"
            />
          </label>
          <label class="space-y-1 text-sm">
            HTTPS port
            <input
              v-model.number="port"
              required
              type="number"
              min="1"
              max="65535"
              class="w-full rounded-md border bg-background px-2 py-1"
            />
          </label>
          <label class="space-y-1 text-sm">
            Certificate name
            <input
              v-model="tlsName"
              required
              maxlength="253"
              autocomplete="off"
              class="w-full rounded-md border bg-background px-2 py-1"
            />
          </label>
          <label class="space-y-1 text-sm">
            {{ profile.customCa ? 'New CA certificate (optional)' : 'CA certificate (optional)' }}
            <textarea
              v-model="caPem"
              rows="2"
              maxlength="24576"
              spellcheck="false"
              class="w-full rounded-md border bg-background px-2 py-1"
            />
          </label>
        </template>
        <label class="space-y-1 text-sm">
          {{ cloud ? 'OAuth client secret' : 'Headscale API key' }}
          <input
            v-model="credential"
            required
            type="password"
            minlength="16"
            maxlength="1024"
            autocomplete="new-password"
            class="w-full rounded-md border bg-background px-2 py-1"
          />
        </label>
      </fieldset>
      <div class="flex flex-wrap gap-2">
        <Button type="submit" :disabled="busy">Save {{ name }} connection</Button>
        <Button
          v-if="profile.configured"
          type="button"
          variant="outline"
          :disabled="busy"
          @click="run('disconnect')"
          >Disconnect {{ name }}</Button
        >
      </div>
    </form>
  </section>
</template>
