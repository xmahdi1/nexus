<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue';
import { api } from '@/lib/api';
import { can } from '@/lib/auth';
import AppLayout from '@/components/AppLayout.vue';
import ToolSettings from '@/components/ToolSettings.vue';
import Button from '@/components/ui/Button.vue';

const step = ref(0);
const account = ref<Awaited<ReturnType<typeof api.auth.me>>>();
const mfa = ref(false);
const loading = ref(true);
const error = ref('');
const steps = ['Administrator', 'Secure access', 'Choose tools', 'Connect a server'];
let mounted = true;

async function loadAccount<T>(read: () => Promise<T>): Promise<T> {
  try {
    return await read();
  } catch (cause) {
    if (!(cause instanceof TypeError)) throw cause;
    await new Promise((resolve) => setTimeout(resolve, 200));
    if (!mounted) throw cause;
    return read();
  }
}

async function load() {
  loading.value = true;
  error.value = '';
  try {
    const [me, status] = await Promise.all([loadAccount(api.auth.me), loadAccount(api.auth.mfaStatus)]);
    account.value = me;
    mfa.value = status.enabled;
  } catch (cause) {
    account.value = undefined;
    error.value = cause instanceof Error ? cause.message : 'Could not load setup. Try again.';
  } finally {
    loading.value = false;
  }
}
onMounted(load);
onUnmounted(() => {
  mounted = false;
});
</script>

<template>
  <AppLayout>
    <div class="max-w-3xl mx-auto space-y-6">
      <header class="space-y-2">
        <h1 class="text-2xl font-semibold">Welcome to Nexus</h1>
        <p class="text-muted-foreground">
          Start with secure access, choose your tools, and connect one server.
        </p>
      </header>
      <p v-if="loading" role="status">Loading your setup…</p>
      <div v-else-if="error" role="alert" class="space-y-3">
        <p>{{ error }}</p>
        <Button @click="load">Try again</Button>
      </div>
      <template v-else-if="account">
        <nav aria-label="Setup steps" class="grid grid-cols-2 sm:grid-cols-4 gap-2">
          <button
            v-for="(label, index) in steps"
            :key="label"
            :aria-current="step === index ? 'step' : undefined"
            class="rounded-lg border p-3 text-sm text-left focus-visible:ring-2 focus-visible:ring-ring"
            :class="step === index ? 'border-primary bg-primary/5' : ''"
            @click="step = index"
          >
            <span class="block text-muted-foreground">Step {{ index + 1 }}</span
            >{{ label }}
          </button>
        </nav>
        <section class="rounded-xl border bg-card p-5 sm:p-6 space-y-4" aria-live="polite">
          <template v-if="step === 0">
            <h2 class="text-lg font-semibold">Your administrator account</h2>
            <p>
              Signed in as <strong>{{ account.user.username }}</strong>.
            </p>
            <p v-if="account.mode === 'owner'">
              Your named account is ready. You can manage invitations and permissions in Settings.
            </p>
            <p v-else>
              This installation uses the legacy administrator. Follow the local owner-activation procedure
              before inviting accounts.
            </p>
            <p class="text-sm text-muted-foreground">
              New installations create their administrator in the trusted local installer before the service
              starts. Account registration is invitation-only.
            </p>
          </template>
          <template v-else-if="step === 1">
            <h2 class="text-lg font-semibold">Protect your access</h2>
            <p>
              {{
                mfa
                  ? 'Two-factor authentication is enabled.'
                  : 'Enable two-factor authentication and save the recovery codes before connecting important servers.'
              }}
            </p>
            <RouterLink to="/settings#security" class="text-primary underline underline-offset-4"
              >Open security settings</RouterLink
            >
            <p>
              Keep the dashboard behind your trusted HTTPS proxy. Save the database, matching configuration
              and exact image version in private recovery storage.
            </p>
            <p class="text-sm text-muted-foreground">
              Changing tool availability does not grant permissions or install software on your servers.
            </p>
          </template>
          <template v-else-if="step === 2">
            <h2 class="text-lg font-semibold">Choose what you need</h2>
            <p>
              Start with the tools you plan to use. You can change these choices later in Settings without
              restarting Nexus.
            </p>
            <ToolSettings />
          </template>
          <template v-else>
            <h2 class="text-lg font-semibold">Connect your first server</h2>
            <ol class="list-decimal pl-5 space-y-2">
              <li>Use a Linux server reachable from the Nexus container over SSH.</li>
              <li>
                Create a dedicated SSH account and key. Give it only the access required by your chosen tools.
              </li>
              <li>Open Servers, select Add Server and enter its address, SSH port, username and key.</li>
              <li>
                Check the host key through a trusted channel, then test the connection. Investigate any
                changed-key warning.
              </li>
            </ol>
            <RouterLink
              v-if="can('servers.create') && can('secrets.create')"
              to="/servers"
              class="inline-flex rounded-md bg-primary text-primary-foreground px-4 py-2 text-sm font-medium"
              >Open Servers</RouterLink
            >
            <p v-else>Ask your administrator for permission to add servers.</p>
            <p class="text-sm text-muted-foreground">
              The controller's localhost is the container itself. Use a reachable host address; never mount
              its Docker socket to solve a remote connection problem.
            </p>
          </template>
        </section>
        <div class="flex flex-wrap items-center justify-between gap-3">
          <RouterLink to="/dashboard" class="text-sm text-muted-foreground underline underline-offset-4"
            >Go to dashboard</RouterLink
          >
          <div class="flex gap-2">
            <Button v-if="step > 0" variant="outline" @click="step--">Back</Button>
            <Button v-if="step < steps.length - 1" @click="step++">Continue</Button>
          </div>
        </div>
      </template>
    </div>
  </AppLayout>
</template>
