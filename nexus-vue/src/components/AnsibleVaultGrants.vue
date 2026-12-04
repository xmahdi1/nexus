<script setup lang="ts">
import { onUnmounted, ref } from 'vue';
import { api, type AnsibleVaultGrant } from '@/lib/api';
import Button from './ui/Button.vue';
import Input from './ui/Input.vue';

const props = defineProps<{ project: string; grants: AnsibleVaultGrant[] }>();
const emit = defineEmits<{ refresh: [] }>();
const path = ref('');
const field = ref('');
const version = ref('1');
const password = ref('');
const revoking = ref('');
const busy = ref(false);
const error = ref('');
let active = true;

function revoke(id: string) {
  revoking.value = id;
  password.value = '';
  error.value = '';
}

async function apply() {
  if (!active || busy.value || !password.value) return;
  const proof = password.value;
  password.value = '';
  error.value = '';
  busy.value = true;
  try {
    if (revoking.value) {
      await api.ansible.revokeVault(props.project, revoking.value, proof);
    } else {
      await api.ansible.grantVault(props.project, {
        path: path.value,
        field: field.value,
        version: Number(version.value),
        password: proof,
      });
    }
    if (!active) return;
    revoking.value = path.value = field.value = '';
    emit('refresh');
  } catch (cause) {
    if (active) error.value = cause instanceof Error ? cause.message : 'Vault access could not be updated.';
  } finally {
    if (active) busy.value = false;
  }
}

onUnmounted(() => {
  active = false;
  password.value = '';
});
</script>

<template>
  <details class="rounded border p-3">
    <summary class="cursor-pointer text-sm font-medium">Project Vault access</summary>
    <p v-if="error" role="alert" class="mt-2 text-sm text-destructive">{{ error }}</p>
    <ul v-if="grants.length" class="mt-2 space-y-2 text-sm">
      <li v-for="grant in grants" :key="grant.id" class="flex flex-wrap items-center justify-between gap-2">
        <span>{{ grant.path }} · {{ grant.field }} · v{{ grant.version }}</span>
        <Button type="button" variant="outline" :disabled="busy" @click="revoke(grant.id)"> Revoke </Button>
      </li>
    </ul>
    <form class="mt-3 space-y-2" @submit.prevent="apply">
      <p v-if="revoking" class="text-sm">Revoke this grant for future runs?</p>
      <div v-else class="grid gap-2 sm:grid-cols-3">
        <label class="text-sm"
          >Secret path<Input v-model="path" :disabled="busy" placeholder="apps/example" required
        /></label>
        <label class="text-sm"
          >Key<Input v-model="field" :disabled="busy" placeholder="password" required
        /></label>
        <label class="text-sm"
          >Version<Input v-model="version" type="number" min="1" :disabled="busy" required
        /></label>
      </div>
      <label class="block text-sm">
        Current password
        <Input v-model="password" type="password" autocomplete="current-password" :disabled="busy" required />
      </label>
      <div class="flex gap-2">
        <Button type="submit" :disabled="busy || !password || (!revoking && (!path || !field || !version))">
          {{ revoking ? 'Confirm revocation' : 'Grant access' }}
        </Button>
        <Button v-if="revoking" type="button" variant="outline" :disabled="busy" @click="revoke('')"
          >Cancel</Button
        >
      </div>
    </form>
  </details>
</template>
