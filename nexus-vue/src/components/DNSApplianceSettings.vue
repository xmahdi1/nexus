<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { api, type DNSApplianceProfile, type DNSApplianceProvider } from '@/lib/api';
import { can } from '@/lib/auth';
import Button from './ui/Button.vue';

const props = defineProps<{ serverId: string; provider: DNSApplianceProvider }>();
const isAdGuard = computed(() => props.provider === 'adguard');
const name = computed(() => (isAdGuard.value ? 'AdGuard Home' : 'Pi-hole'));
const emit = defineEmits<{ saved: [] }>();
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
const profile = ref<DNSApplianceProfile>();
const address = ref('');
const port = ref(443);
const tlsName = ref('');
const caPem = ref('');
const password = ref('');
const username = ref('');
let request = 0;

function clearCredentials() {
  password.value = '';
  username.value = '';
}

function close() {
  request++;
  open.value = false;
  busy.value = false;
  profile.value = undefined;
  error.value = '';
  caPem.value = '';
  clearCredentials();
}

async function run(action: 'load' | 'save' | 'disconnect') {
  if (!allowed.value || busy.value) return;
  if (
    action === 'disconnect' &&
    !window.confirm(`Stop collecting ${name.value} inventory through this host?`)
  )
    return;
  const { serverId: server, provider } = props;
  const version = ++request;
  const revision = profile.value?.revision ?? '';
  open.value = true;
  busy.value = true;
  error.value = '';
  try {
    let next: DNSApplianceProfile;
    if (action === 'save') {
      const input = {
        revision,
        address: address.value.trim(),
        port: port.value,
        tlsName: tlsName.value.trim(),
        caPem: caPem.value.trim(),
        keepCa: !!profile.value?.customCa && !caPem.value.trim(),
        password: password.value,
        username: isAdGuard.value ? username.value : undefined,
      };
      clearCredentials();
      next = await api.inventory.saveDNSAppliance(server, provider, input);
    } else if (action === 'disconnect') {
      next = await api.inventory.removeDNSAppliance(server, provider, revision);
    } else {
      next = await api.inventory.dnsAppliance(server, provider);
    }
    if (version !== request || !allowed.value) return;
    profile.value = next;
    address.value = next.address;
    port.value = next.port || 443;
    tlsName.value = next.tlsName;
    caPem.value = '';
    if (action !== 'load') emit('saved');
  } catch (cause) {
    if (version === request && allowed.value)
      error.value = cause instanceof Error ? cause.message : `${name.value} settings unavailable.`;
  } finally {
    if (version === request) busy.value = false;
  }
}
watch([() => props.serverId, () => props.provider, allowed], close, { flush: 'sync' });
onUnmounted(close);
</script>

<template>
  <section v-if="allowed" :aria-label="`${name} collection`" class="space-y-3 rounded-md border p-3">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <h3 class="font-medium">{{ name }}</h3>
      <Button v-if="!open" variant="outline" @click="run('load')">{{ name }} settings</Button>
      <Button v-else variant="outline" @click="close">Close {{ name }} settings</Button>
    </div>
    <p v-if="open && error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <Button v-if="open && error" variant="outline" @click="run('load')">Reload {{ name }} settings</Button>
    <form v-if="open && profile" class="space-y-3" @submit.prevent="run('save')">
      <p class="text-sm text-muted-foreground">
        {{
          isAdGuard
            ? 'Nexus reads DNS rewrites through this SSH host. Verify its host key and use the AdGuard Home sign-in credentials.'
            : 'Nexus reads local DNS records through this SSH host. Verify its host key and use a Pi-hole v6 application password without configuration write access.'
        }}
      </p>
      <fieldset :disabled="busy" class="grid gap-3 md:grid-cols-2">
        <label class="text-sm">
          Appliance IP address
          <input
            v-model="address"
            class="block w-full rounded border bg-background p-2"
            maxlength="64"
            required
          />
        </label>
        <label class="text-sm">
          HTTPS port
          <input
            v-model.number="port"
            type="number"
            min="1"
            max="65535"
            class="block w-full rounded border bg-background p-2"
            required
          />
        </label>
        <label class="text-sm md:col-span-2">
          Name on the TLS certificate
          <input
            v-model="tlsName"
            class="block w-full rounded border bg-background p-2"
            maxlength="253"
            required
          />
        </label>
        <label class="text-sm md:col-span-2">
          CA certificate (PEM)
          <textarea
            v-model="caPem"
            class="block w-full rounded border bg-background p-2"
            rows="3"
            maxlength="24576"
          />
        </label>
        <p v-if="profile.customCa" class="text-sm text-muted-foreground md:col-span-2">
          Leave blank to keep the current CA.
        </p>
        <label v-if="isAdGuard" class="text-sm">
          AdGuard Home username
          <input
            v-model="username"
            class="block w-full rounded border bg-background p-2"
            maxlength="128"
            required
            autocomplete="off"
          />
        </label>
        <label class="text-sm" :class="{ 'md:col-span-2': !isAdGuard }">
          {{ isAdGuard ? 'AdGuard Home password' : 'Pi-hole application password' }}
          <input
            v-model="password"
            type="password"
            class="block w-full rounded border bg-background p-2"
            maxlength="256"
            required
            autocomplete="new-password"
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
