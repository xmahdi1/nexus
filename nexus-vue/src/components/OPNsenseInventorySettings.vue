<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { api, type OPNsenseInventoryProfile } from '@/lib/api';
import { can } from '@/lib/auth';
import Button from './ui/Button.vue';

const props = defineProps<{ serverId: string }>();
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
const profile = ref<OPNsenseInventoryProfile>();
const address = ref('');
const port = ref(443);
const tlsName = ref('');
const caPem = ref('');
const apiKey = ref('');
const apiSecret = ref('');
const unboundDns = ref(false);
const keaIpv4 = ref(false);
const keaIpv6 = ref(false);
const firewallRules = ref(false);
const dnsmasqDhcp = ref(false);
let request = 0;

function clearCredentials() {
  apiKey.value = '';
  apiSecret.value = '';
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
  if (action === 'disconnect' && !window.confirm('Stop collecting OPNsense inventory through this host?'))
    return;
  const server = props.serverId;
  const version = ++request;
  const revision = profile.value?.revision ?? '';
  open.value = true;
  busy.value = true;
  error.value = '';
  try {
    let next: OPNsenseInventoryProfile;
    if (action === 'save') {
      const input = {
        revision,
        address: address.value.trim(),
        port: port.value,
        tlsName: tlsName.value.trim(),
        caPem: caPem.value.trim(),
        keepCa: !!profile.value?.customCa && !caPem.value.trim(),
        apiKey: apiKey.value.trim(),
        apiSecret: apiSecret.value.trim(),
        unboundDns: unboundDns.value,
        keaIpv4: keaIpv4.value,
        keaIpv6: keaIpv6.value,
        firewallRules: firewallRules.value,
        dnsmasqDhcp: dnsmasqDhcp.value,
      };
      clearCredentials();
      next = await api.inventory.saveOPNsense(server, input);
    } else if (action === 'disconnect') {
      next = await api.inventory.removeOPNsense(server, revision);
    } else {
      next = await api.inventory.opnsense(server);
    }
    if (version !== request || !allowed.value) return;
    profile.value = next;
    address.value = next.address;
    port.value = next.port || 443;
    tlsName.value = next.tlsName;
    caPem.value = '';
    unboundDns.value = next.unboundDns;
    keaIpv4.value = next.keaIpv4;
    keaIpv6.value = next.keaIpv6;
    firewallRules.value = next.firewallRules;
    dnsmasqDhcp.value = next.dnsmasqDhcp;
    if (action !== 'load') emit('saved');
  } catch (cause) {
    if (version === request && allowed.value)
      error.value = cause instanceof Error ? cause.message : 'OPNsense settings unavailable.';
  } finally {
    if (version === request) busy.value = false;
  }
}
watch([() => props.serverId, allowed], close, { flush: 'sync' });
onUnmounted(close);
</script>

<template>
  <section v-if="allowed" aria-label="OPNsense collection" class="space-y-3 rounded-md border p-3">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <h3 class="font-medium">OPNsense</h3>
      <Button v-if="!open" variant="outline" @click="run('load')">OPNsense settings</Button>
      <Button v-else variant="outline" @click="close">Close OPNsense settings</Button>
    </div>
    <p v-if="open && error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <Button v-if="open && error" variant="outline" @click="run('load')">Reload OPNsense settings</Button>
    <form v-if="open && profile" class="space-y-3" @submit.prevent="run('save')">
      <p class="text-sm text-muted-foreground">
        Nexus reads the firewall API through this SSH host. Verify the host key first. Collected data follows
        this host's Inventory permissions.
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
        <label class="text-sm">
          OPNsense API key
          <input
            v-model="apiKey"
            class="block w-full rounded border bg-background p-2"
            maxlength="256"
            required
            autocomplete="off"
          />
        </label>
        <label class="text-sm">
          OPNsense API secret
          <input
            v-model="apiSecret"
            type="password"
            class="block w-full rounded border bg-background p-2"
            maxlength="256"
            required
            autocomplete="new-password"
          />
        </label>
        <label class="flex items-center gap-2 text-sm md:col-span-2">
          <input v-model="unboundDns" type="checkbox" /> Include Unbound address overrides
        </label>
        <label class="flex items-center gap-2 text-sm">
          <input v-model="keaIpv4" type="checkbox" /> Include Kea DHCPv4 leases
        </label>
        <label class="flex items-center gap-2 text-sm">
          <input v-model="keaIpv6" type="checkbox" /> Include Kea DHCPv6 leases
        </label>
        <label class="flex items-center gap-2 text-sm md:col-span-2">
          <input v-model="firewallRules" type="checkbox" /> Include configured firewall rules
        </label>
        <label class="flex items-center gap-2 text-sm md:col-span-2">
          <input v-model="dnsmasqDhcp" type="checkbox" /> Include Dnsmasq DHCP leases
        </label>
      </fieldset>
      <div class="flex flex-wrap gap-2">
        <Button type="submit" :disabled="busy">Save OPNsense connection</Button>
        <Button
          v-if="profile.configured"
          type="button"
          variant="outline"
          :disabled="busy"
          @click="run('disconnect')"
          >Disconnect OPNsense</Button
        >
      </div>
    </form>
  </section>
</template>
