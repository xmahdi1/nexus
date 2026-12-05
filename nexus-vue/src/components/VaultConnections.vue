<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import {
  api,
  type DeployedApp,
  type Server,
  type ManagedVaultConnection,
  type VaultComposeTarget,
} from '@/lib/api';
import { can } from '@/lib/auth';
import Button from './ui/Button.vue';
import Input from './ui/Input.vue';

const connections = ref<ManagedVaultConnection[]>([]);
const servers = ref<Server[]>([]);
const serverId = ref('');
const unit = ref('');
const kind = ref<'systemd' | 'compose'>('systemd');
const apps = ref<DeployedApp[]>([]);
const targets = ref<VaultComposeTarget[]>([]);
const appId = ref('');
const selectedService = ref('');
const loadingCompose = ref(false);
const path = ref('');
const password = ref('');
const actionPassword = ref('');
const pending = ref<{ kind: 'revoke' | 'rotate' | 'cleanup'; connection: ManagedVaultConnection }>();
const approved = ref(false);
const busy = ref(false);
const error = ref('');
const allowed = computed(() => can('secrets.use') && can('secrets.reveal') && can('integrations.manage'));
let generation = 0;
let lookup = 0;
const permitted = (id: string) => can('servers.read', id) && can('servers.execute', id);
const composePermitted = (id: string) =>
  permitted(id) && can('docker.read', id) && can('deployments.read', id) && can('deployments.execute', id);
const selectedTarget = computed(() =>
  targets.value.find((target) => target.service === selectedService.value),
);
const selectionReady = computed(() =>
  kind.value === 'systemd' ? !!unit.value : !!appId.value && !!selectedTarget.value,
);

function clear() {
  generation++;
  busy.value = false;
  connections.value = [];
  servers.value = [];
  serverId.value = '';
  unit.value = path.value = '';
  password.value = actionPassword.value = '';
  approved.value = false;
  pending.value = undefined;
  clearCompose();
}

function clearCompose() {
  lookup++;
  loadingCompose.value = false;
  apps.value = [];
  targets.value = [];
  appId.value = selectedService.value = '';
}

function current(ticket: number) {
  return generation === ticket && allowed.value;
}

async function load() {
  if (busy.value || !allowed.value) return;
  const ticket = ++generation;
  busy.value = true;
  try {
    const [available, saved] = await Promise.all([api.servers.list(), api.vaultSetup.connections()]);
    if (!current(ticket)) return;
    servers.value = available.filter((server) => permitted(server.id));
    connections.value = saved.filter((connection) => allowedConnection(connection));
  } catch (cause) {
    if (current(ticket))
      error.value = cause instanceof Error ? cause.message : 'Vault connections are unavailable.';
  } finally {
    if (current(ticket)) busy.value = false;
  }
}

function allowedConnection(connection: ManagedVaultConnection) {
  return connection.kind === 'compose'
    ? composePermitted(connection.serverId)
    : permitted(connection.serverId);
}

watch(
  () => [kind.value, serverId.value, allowed.value && composePermitted(serverId.value)],
  async () => {
    clearCompose();
    const host = serverId.value;
    if (kind.value !== 'compose') return;
    if (!host || !allowed.value || !composePermitted(host)) {
      kind.value = 'systemd';
      return;
    }
    const ticket = ++lookup;
    loadingCompose.value = true;
    try {
      const saved = await api.templates.listDeployed(host);
      if (ticket === lookup && allowed.value && composePermitted(host)) apps.value = saved;
    } catch (cause) {
      if (ticket === lookup)
        error.value = cause instanceof Error ? cause.message : 'Could not load saved apps.';
    } finally {
      if (ticket === lookup) loadingCompose.value = false;
    }
  },
  { flush: 'sync' },
);

watch(
  [serverId, kind, appId, selectedService, unit, path],
  () => {
    password.value = '';
    approved.value = false;
  },
  { flush: 'sync' },
);

watch(
  appId,
  async (id) => {
    targets.value = [];
    selectedService.value = '';
    const host = serverId.value;
    if (!id || !host || !allowed.value || !composePermitted(host)) return;
    const ticket = ++lookup;
    loadingCompose.value = true;
    error.value = '';
    try {
      const available = await api.vaultSetup.composeTargets(host, id);
      if (ticket === lookup && allowed.value && composePermitted(host)) targets.value = available;
    } catch (cause) {
      if (ticket === lookup)
        error.value = cause instanceof Error ? cause.message : 'Could not inspect the app.';
    } finally {
      if (ticket === lookup) loadingCompose.value = false;
    }
  },
  { flush: 'sync' },
);

async function attach() {
  if (
    busy.value ||
    !allowed.value ||
    !permitted(serverId.value) ||
    !selectionReady.value ||
    (kind.value === 'compose' && !composePermitted(serverId.value)) ||
    !path.value ||
    !approved.value ||
    !password.value
  )
    return;
  const ticket = ++generation;
  const proof = password.value;
  password.value = '';
  approved.value = false;
  error.value = '';
  busy.value = true;
  try {
    const target = selectedTarget.value;
    if (kind.value === 'compose' && target) {
      await api.vaultSetup.connectCompose(serverId.value, appId.value, target, path.value, proof);
    } else {
      await api.vaultSetup.connect(serverId.value, unit.value, path.value, proof);
    }
    if (current(ticket)) {
      unit.value = path.value = '';
      appId.value = selectedService.value = '';
    }
  } catch (cause) {
    if (current(ticket))
      error.value = cause instanceof Error ? cause.message : 'Could not finish the connection.';
  } finally {
    if (current(ticket)) busy.value = false;
  }
  if (current(ticket)) await load();
}

function cancelAction() {
  pending.value = undefined;
  actionPassword.value = '';
}

async function applyAction() {
  const action = pending.value;
  if (
    busy.value ||
    !allowed.value ||
    !action ||
    !allowedConnection(action.connection) ||
    !actionPassword.value
  )
    return;
  const ticket = ++generation;
  const proof = actionPassword.value;
  actionPassword.value = '';
  busy.value = true;
  error.value = '';
  try {
    const { id, revision } = action.connection;
    switch (action.kind) {
      case 'revoke':
        await api.vaultSetup.revoke(id, proof);
        break;
      case 'rotate':
        await api.vaultSetup.rotateConnection(id, revision, proof);
        break;
      case 'cleanup':
        await api.vaultSetup.cleanupConnection(id, proof);
        break;
    }
    if (current(ticket)) cancelAction();
  } catch (cause) {
    if (current(ticket))
      error.value = cause instanceof Error ? cause.message : 'Could not update the connection.';
  } finally {
    if (current(ticket)) busy.value = false;
  }
  if (current(ticket)) await load();
}

watch(
  () => allowed.value && connections.value.every(allowedConnection),
  (available) => {
    if (!available) clear();
  },
  { flush: 'sync' },
);
onMounted(load);
onUnmounted(clear);
</script>

<template>
  <details v-if="allowed" class="border-t pt-3">
    <summary class="cursor-pointer text-sm font-medium">App connections</summary>
    <div class="mt-3 space-y-3">
      <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
      <Button variant="outline" :disabled="busy" @click="load">Refresh connections</Button>
      <ul v-if="connections.length" class="space-y-2">
        <li v-for="connection in connections" :key="connection.id" class="rounded border p-3 text-sm">
          <div class="flex flex-wrap items-start justify-between gap-2">
            <div class="min-w-0">
              <p class="font-medium">{{ connection.workload }}</p>
              <p class="break-words text-muted-foreground">{{ connection.path }}</p>
              <p v-if="connection.cleanupPending">Revoked · server cleanup pending</p>
              <p v-else-if="connection.state === 'ready'">
                {{ connection.connected ? 'Connected' : 'Reconnecting' }}
              </p>
              <p v-else-if="connection.state === 'degraded'">Setup needs attention</p>
              <p v-else class="capitalize">{{ connection.state }}</p>
              <p v-if="connection.state !== 'revoked'" class="text-muted-foreground">
                Expires {{ new Date(connection.expiresAt).toLocaleDateString() }}
              </p>
            </div>
            <div class="flex flex-wrap gap-2">
              <template v-if="connection.state !== 'revoked'">
                <Button variant="outline" :disabled="busy" @click="pending = { kind: 'rotate', connection }">
                  Rotate credentials
                </Button>
                <Button variant="outline" :disabled="busy" @click="pending = { kind: 'revoke', connection }">
                  Revoke access
                </Button>
              </template>
              <Button
                v-else-if="connection.cleanupPending"
                variant="outline"
                :disabled="busy"
                @click="pending = { kind: 'cleanup', connection }"
              >
                Retry server cleanup
              </Button>
            </div>
          </div>
        </li>
      </ul>
      <form v-if="pending" class="space-y-3 rounded border p-3" @submit.prevent="applyAction">
        <p v-if="pending.kind === 'revoke'" class="text-sm">
          Revoke Vault access for {{ pending.connection.workload }}.
        </p>
        <p v-else-if="pending.kind === 'rotate'" class="text-sm">
          Replace the credentials and restart {{ pending.connection.workload }}.
        </p>
        <p v-else class="text-sm">Remove the Vault connection files for {{ pending.connection.workload }}.</p>
        <label class="block text-sm">
          Connection confirmation password
          <Input v-model="actionPassword" type="password" autocomplete="current-password" :disabled="busy" />
        </label>
        <Button type="submit" :disabled="busy || !actionPassword">Confirm</Button>
        <Button type="button" variant="outline" :disabled="busy" @click="cancelAction">Cancel</Button>
      </form>
      <form v-else class="space-y-3 rounded border p-3" @submit.prevent="attach">
        <p class="font-medium">Connect an app</p>
        <label class="block text-sm">
          Server
          <select v-model="serverId" class="block w-full rounded border bg-background p-2" :disabled="busy">
            <option value="">Choose a server</option>
            <option v-for="server in servers" :key="server.id" :value="server.id">{{ server.name }}</option>
          </select>
        </label>
        <label v-if="serverId && composePermitted(serverId)" class="block text-sm">
          Workload
          <select v-model="kind" class="block w-full rounded border bg-background p-2" :disabled="busy">
            <option value="systemd">Systemd service</option>
            <option value="compose">Saved Compose app</option>
          </select>
        </label>
        <template v-if="kind === 'compose'">
          <label class="block text-sm">
            Saved app
            <select
              v-model="appId"
              class="block w-full rounded border bg-background p-2"
              :disabled="busy || loadingCompose"
            >
              <option value="">Choose an app</option>
              <option v-for="app in apps" :key="app.id" :value="app.id">{{ app.name }}</option>
            </select>
          </label>
          <label class="block text-sm">
            Compose service
            <select
              v-model="selectedService"
              class="block w-full rounded border bg-background p-2"
              :disabled="busy || loadingCompose || !appId"
            >
              <option value="">Choose a running service</option>
              <option v-for="target in targets" :key="target.service" :value="target.service">
                {{ target.service }}
              </option>
            </select>
          </label>
          <p v-if="appId && !loadingCompose && !targets.length" class="text-sm text-muted-foreground">
            No compatible running service found.
          </p>
        </template>
        <div class="grid gap-3 sm:grid-cols-2">
          <label v-if="kind === 'systemd'" class="block text-sm">
            Service unit
            <Input v-model="unit" placeholder="app.service" :disabled="busy" />
          </label>
          <label class="block text-sm">
            Vault secret path
            <Input v-model="path" placeholder="apps/example" :disabled="busy" />
          </label>
        </div>
        <label class="block text-sm">
          Connection password
          <Input v-model="password" type="password" autocomplete="current-password" :disabled="busy" />
        </label>
        <label class="flex gap-2 text-sm">
          <input v-model="approved" type="checkbox" :disabled="busy" />
          {{
            kind === 'compose'
              ? 'Update the app configuration and restart this service'
              : 'Restart the service with its Vault connection'
          }}
        </label>
        <Button
          type="submit"
          :disabled="busy || !serverId || !selectionReady || !path || !password || !approved"
          >Connect service</Button
        >
      </form>
    </div>
  </details>
</template>
