<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import AppLayout from '@/components/AppLayout.vue';
import Button from '@/components/ui/Button.vue';
import Input from '@/components/ui/Input.vue';
import VaultKV from '@/components/VaultKV.vue';
import VaultConnections from '@/components/VaultConnections.vue';
import { api, type ToolSettingsState, type VaultRestoreStatus } from '@/lib/api';
import { can } from '@/lib/auth';
import { featureFlags } from '@/lib/features';

const state = ref<ToolSettingsState>();
const confirmed = ref(false);
const ownerLoaded = ref(false);
const operation = ref('');
const password = ref('');
const firstShare = ref('');
const secondShare = ref('');
const restore = ref<VaultRestoreStatus>();
const restoreFile = ref<File>();
const restorePassword = ref('');
const backupSaved = ref(false);
const pending = ref(false);
const message = ref('');
const error = ref('');
const allowed = computed(() => can('settings.manage') && can('integrations.manage'));
const status = computed(() => state.value?.managed?.vault);
const enabled = computed(() => featureFlags.value.managedVault && featureFlags.value.vault);
const restoreNeedsReview = computed(
  () => restore.value?.state === 'submitted' || restore.value?.state === 'unconfirmed',
);
const managedMounts = ['nexus'];
let generation = 0;
let alive = true;
let polls = 0;
let timer: ReturnType<typeof setInterval> | undefined;

function clearPrivate() {
  operation.value = '';
  password.value = '';
  firstShare.value = '';
  secondShare.value = '';
  restoreFile.value = undefined;
  restorePassword.value = '';
  backupSaved.value = false;
  restore.value = undefined;
}

function current(ticket: number) {
  return alive && ticket === generation && allowed.value;
}

function saveDownload(data: Blob, name: string) {
  const url = URL.createObjectURL(data);
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

async function load(initial = false) {
  if (pending.value || !allowed.value) return;
  const ticket = ++generation;
  pending.value = true;
  error.value = '';
  try {
    if (initial) await api.features();
    const tools = await api.toolSettings.read();
    if (!current(ticket)) return;
    state.value = tools;
    if (tools.managed?.vault) {
      const setup = await api.vaultSetup.status();
      if (current(ticket)) {
        confirmed.value = setup.confirmed;
        ownerLoaded.value = true;
      }
      if (setup.confirmed && enabled.value && current(ticket)) {
        const status = await api.vaultSetup.restoreStatus();
        if (current(ticket)) restore.value = status;
      }
    }
  } catch (cause) {
    if (current(ticket)) error.value = cause instanceof Error ? cause.message : 'Vault is unavailable.';
  } finally {
    if (current(ticket)) pending.value = false;
  }
}

async function submit() {
  if (pending.value || !enabled.value || !allowed.value || !ownerLoaded.value || !password.value) return;
  const ticket = ++generation;
  const proof = password.value;
  password.value = '';
  pending.value = true;
  error.value = '';
  message.value = '';
  try {
    if (confirmed.value) {
      const first = firstShare.value;
      const second = secondShare.value;
      firstShare.value = '';
      secondShare.value = '';
      await api.vaultSetup.unseal(proof, first, second);
      if (current(ticket)) message.value = 'Vault accepted the recovery shares.';
    } else if (operation.value) {
      await api.vaultSetup.confirm(proof, operation.value);
      if (current(ticket)) {
        confirmed.value = true;
        operation.value = '';
      }
    } else {
      const result = await api.vaultSetup.bootstrap(proof);
      if (current(ticket) && enabled.value) {
        saveDownload(
          new Blob([JSON.stringify(result.recovery, null, 2)], { type: 'application/json' }),
          'nexus-vault-recovery.json',
        );
        operation.value = result.operationId;
        message.value = 'Keep the recovery file somewhere private.';
      }
    }
  } catch (cause) {
    if (current(ticket)) error.value = cause instanceof Error ? cause.message : 'Vault setup is unavailable.';
    return;
  } finally {
    if (current(ticket)) pending.value = false;
  }
  if (current(ticket)) await load();
}

async function downloadSnapshot() {
  if (pending.value || !enabled.value || !allowed.value || !confirmed.value || !password.value) return;
  const ticket = ++generation;
  const proof = password.value;
  password.value = '';
  pending.value = true;
  error.value = '';
  message.value = '';
  try {
    const archive = await api.vaultSetup.snapshot(proof);
    if (current(ticket) && enabled.value) saveDownload(archive, 'nexus-vault.snap');
  } catch (cause) {
    if (current(ticket))
      error.value = cause instanceof Error ? cause.message : 'Vault snapshot is unavailable.';
  } finally {
    if (current(ticket)) pending.value = false;
  }
}

function selectSnapshot(event: Event) {
  const field = event.target as HTMLInputElement;
  const file = field.files?.[0];
  restoreFile.value = undefined;
  if (!file) return;
  if (file.size === 0 || file.size > 16 * 1024 * 1024) {
    field.value = '';
    error.value = 'Choose a Vault snapshot up to 16 MiB.';
    return;
  }
  restoreFile.value = file;
  error.value = '';
}

async function submitRestore(review = false) {
  if (pending.value || !enabled.value || !allowed.value || !restore.value || !restorePassword.value) return;
  const previous = restore.value.operationId ?? '';
  const archive = restoreFile.value;
  if (
    review
      ? !restoreNeedsReview.value || !previous
      : !archive || !backupSaved.value || restoreNeedsReview.value
  )
    return;
  const ticket = ++generation;
  const proof = restorePassword.value;
  restorePassword.value = '';
  restoreFile.value = undefined;
  backupSaved.value = false;
  pending.value = true;
  error.value = '';
  message.value = '';
  try {
    const result =
      review || !archive
        ? await api.vaultSetup.reviewRestore(proof, previous)
        : await api.vaultSetup.restore(proof, crypto.randomUUID().replaceAll('-', ''), previous, archive);
    if (current(ticket) && enabled.value) restore.value = result;
  } catch (cause) {
    if (current(ticket)) {
      restore.value = undefined;
      error.value = cause instanceof Error ? cause.message : 'Refresh Vault to check the restore.';
    }
  } finally {
    if (current(ticket)) pending.value = false;
  }
}

async function importShares(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = '';
  const ticket = generation;
  if (!file || !enabled.value || !current(ticket)) return;
  try {
    if (file.size > 16384) throw new Error();
    const kit = JSON.parse(await file.text());
    const shares = kit.keys_base64;
    if (
      !Array.isArray(shares) ||
      shares.length !== 3 ||
      !shares.every((share) => typeof share === 'string' && /^[a-zA-Z0-9+/=]{24,172}$/.test(share))
    )
      throw new Error();
    if (current(ticket) && enabled.value) [firstShare.value, secondShare.value] = shares;
  } catch {
    if (current(ticket)) error.value = 'Choose a Vault recovery file or enter two shares.';
  }
}

watch(allowed, (value) => {
  if (!value) {
    generation++;
    pending.value = false;
    ownerLoaded.value = false;
    clearPrivate();
  }
});
watch(enabled, (value, previous) => {
  if (!value && previous) {
    generation++;
    pending.value = false;
    ownerLoaded.value = false;
    clearPrivate();
  }
});
onMounted(() => {
  void load(true);
  timer = setInterval(() => {
    if (
      enabled.value &&
      polls < 12 &&
      !pending.value &&
      !operation.value &&
      ((status.value?.state === 'preparing' && !status.value.reason) ||
        status.value?.reason === 'health_check')
    ) {
      polls++;
      void load();
    }
  }, 1500);
});
onUnmounted(() => {
  alive = false;
  generation++;
  if (timer) clearInterval(timer);
  clearPrivate();
});
</script>

<template>
  <AppLayout>
    <div class="max-w-3xl mx-auto p-4 sm:p-6 space-y-4">
      <header class="flex flex-wrap gap-3 justify-between items-center">
        <h1 class="text-2xl font-semibold">Vault</h1>
        <Button v-if="allowed" variant="outline" :disabled="pending" @click="load()">Refresh</Button>
      </header>
      <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
      <p v-if="message" role="status" class="text-sm">{{ message }}</p>
      <p v-if="!allowed">The installation owner manages Vault recovery.</p>
      <p v-else-if="!enabled && !pending">
        Enable Vault in <RouterLink class="underline" to="/settings#tools">Settings</RouterLink>.
      </p>
      <section v-else-if="status?.state === 'ready'" class="bg-card border rounded-xl p-5 space-y-2">
        <h2 class="font-medium">Vault is ready</h2>
        <p v-if="status.version" class="text-sm text-muted-foreground">{{ status.version }}</p>
        <VaultKV :mounts="managedMounts" managed />
        <VaultConnections v-if="confirmed" />
        <details v-if="confirmed" class="border-t pt-3">
          <summary class="cursor-pointer text-sm font-medium">Vault backup</summary>
          <form class="mt-3 space-y-3" @submit.prevent="downloadSnapshot">
            <p class="text-sm text-muted-foreground">
              Store the snapshot privately, separate from the recovery shares.
            </p>
            <label class="block text-sm">
              Current password
              <Input v-model="password" type="password" autocomplete="current-password" :disabled="pending" />
            </label>
            <Button type="submit" variant="outline" :disabled="pending || !password"
              >Download snapshot</Button
            >
          </form>
        </details>
        <details v-if="restore" class="border-t pt-3">
          <summary class="cursor-pointer text-sm font-medium">Restore Vault</summary>
          <form v-if="restoreNeedsReview" class="mt-3 space-y-3" @submit.prevent="submitRestore(true)">
            <p class="text-sm" role="status">
              {{
                restore.state === 'submitted'
                  ? 'Vault accepted the snapshot. Check your restored secrets before resuming writes.'
                  : 'The restore outcome is unconfirmed. Check your secrets before continuing.'
              }}
            </p>
            <label class="block text-sm">
              Restore password
              <Input
                v-model="restorePassword"
                type="password"
                autocomplete="current-password"
                :disabled="pending"
              />
            </label>
            <Button type="submit" variant="outline" :disabled="pending || !restorePassword"
              >I checked the secrets</Button
            >
          </form>
          <form v-else class="mt-3 space-y-3" @submit.prevent="submitRestore()">
            <p v-if="restore.state === 'rejected'" role="alert" class="text-sm text-destructive">
              Vault rejected that snapshot. Choose one from this installation.
            </p>
            <p class="text-sm text-muted-foreground">
              Restoring replaces current Vault data. Save a fresh snapshot first.
            </p>
            <label :key="restore.state + (restore.operationId ?? '')" class="block text-sm">
              Vault snapshot file
              <Input
                type="file"
                accept=".snap,application/octet-stream"
                :disabled="pending"
                @change="selectSnapshot"
              />
            </label>
            <label class="flex items-center gap-2 text-sm">
              <input v-model="backupSaved" type="checkbox" :disabled="pending" />
              I saved the current snapshot
            </label>
            <label class="block text-sm">
              Restore password
              <Input
                v-model="restorePassword"
                type="password"
                autocomplete="current-password"
                :disabled="pending"
              />
            </label>
            <Button type="submit" :disabled="pending || !restoreFile || !backupSaved || !restorePassword">
              Restore snapshot
            </Button>
          </form>
        </details>
      </section>
      <form
        v-else-if="
          ownerLoaded &&
          (['uninitialized', 'sealed', 'controller_pending'].includes(status?.reason ?? '') || operation)
        "
        class="bg-card border rounded-xl p-5 space-y-4"
        @submit.prevent="submit"
      >
        <h2 class="font-medium">{{ confirmed ? 'Unseal Vault' : 'Set up Vault' }}</h2>
        <template v-if="confirmed">
          <label class="block text-sm">
            Recovery file
            <Input type="file" accept=".json,application/json" :disabled="pending" @change="importShares" />
          </label>
          <div class="grid sm:grid-cols-2 gap-3">
            <label class="block text-sm">
              First recovery share
              <Input v-model="firstShare" type="password" autocomplete="off" :disabled="pending" />
            </label>
            <label class="block text-sm">
              Second recovery share
              <Input v-model="secondShare" type="password" autocomplete="off" :disabled="pending" />
            </label>
          </div>
        </template>
        <p v-else class="text-sm text-muted-foreground">
          {{
            operation
              ? 'Confirm once you have saved the file. Nexus will discard its recovery key.'
              : 'Save the recovery file. Vault needs two of its shares after a restart.'
          }}
        </p>
        <label class="block text-sm">
          Current password
          <Input v-model="password" type="password" autocomplete="current-password" :disabled="pending" />
        </label>
        <Button
          type="submit"
          :disabled="pending || !password || (confirmed && (!firstShare || !secondShare))"
        >
          {{
            confirmed ? 'Unseal Vault' : operation ? 'I saved the recovery file' : 'Download recovery file'
          }}
        </Button>
      </form>
      <p v-else-if="enabled" class="text-sm text-muted-foreground">
        {{
          status?.state === 'preparing' ? 'Starting Vault.' : 'Vault is unavailable. Check Tools in Settings.'
        }}
      </p>
    </div>
  </AppLayout>
</template>
