import { computed, onMounted, onUnmounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { api, type Server } from '@/lib/api';
import { can, canAny } from '@/lib/auth';

export function useWorkspaceServer(permitted: (id: string) => boolean, permitLocal?: () => boolean) {
  const route = useRoute();
  const router = useRouter();
  const servers = ref<Server[]>([]);
  const loaded = ref(false);
  const error = ref('');
  const requested = computed(() => (typeof route.query.server === 'string' ? route.query.server : ''));
  const choices = computed(() =>
    servers.value.filter((server) => can('servers.read', server.id) && permitted(server.id)),
  );
  const local = computed(() => permitLocal?.() ?? false);
  const selected = computed({
    get() {
      if (!requested.value) return local.value ? 'nexus' : (choices.value[0]?.id ?? '');
      if (requested.value === 'nexus' && local.value) return 'nexus';
      return choices.value.some((server) => server.id === requested.value) ? requested.value : '';
    },
    set(server: string) {
      void router.replace({ query: { server: server || undefined } });
    },
  });
  const unavailable = computed(() => loaded.value && !!requested.value && !selected.value);
  let generation = 0;
  let alive = true;

  async function load() {
    const version = ++generation;
    error.value = '';
    try {
      const next = canAny('servers.read') ? await api.servers.list() : [];
      if (alive && version === generation) {
        servers.value = next;
        loaded.value = true;
      }
    } catch (cause) {
      if (alive && version === generation) {
        servers.value = [];
        error.value = cause instanceof Error ? cause.message : 'Servers are unavailable.';
      }
    }
  }

  onMounted(load);
  onUnmounted(() => {
    alive = false;
    generation++;
  });
  return { choices, selected, unavailable, error, load };
}
