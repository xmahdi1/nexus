import { api } from './api';
import { resetFeatures } from './features';
import { shallowRef } from 'vue';
import { setToolPreferenceUser } from './tool-preferences';

let authenticated = false;
const capabilities = shallowRef<{ global: Record<string, boolean>; servers: Record<string, string[]> }>({
  global: {},
  servers: {},
});
let generation = 0;
let verification: Promise<boolean> | undefined;
let loggingOut: Promise<unknown> | undefined;
export function can(permission: string, serverId = ''): boolean {
  return (
    !!capabilities.value.global[permission] ||
    !!(serverId && capabilities.value.servers[serverId]?.includes(permission))
  );
}
export function canAny(permission: string): boolean {
  return (
    can(permission) || Object.values(capabilities.value.servers).some((values) => values.includes(permission))
  );
}
// Remove the obsolete hint; it is never used to decide authentication.
try {
  if (typeof localStorage !== 'undefined') localStorage.removeItem('nexus_authed');
} catch {
  /* Storage is optional. */
}
export function isAuthed(): boolean {
  return authenticated;
}
export function verifySession(): Promise<boolean> {
  if (loggingOut) return Promise.resolve(false);
  if (verification) return verification;
  const pending = readSession(generation);
  verification = pending;
  void pending.then(() => {
    if (verification === pending) verification = undefined;
  });
  return pending;
}

async function readSession(current: number): Promise<boolean> {
  try {
    const me = await api.auth.me();
    const next = await api.auth.permissions();
    if (current !== generation) return false;
    setToolPreferenceUser(me.user.id);
    capabilities.value = next;
    authenticated = true;
    return true;
  } catch {
    if (current === generation) {
      authenticated = false;
      resetFeatures();
      setToolPreferenceUser('');
      capabilities.value = { global: {}, servers: {} };
    }
    return false;
  }
}
export async function markAuthed(): Promise<void> {
  ++generation;
  verification = undefined;
  if (!(await verifySession())) throw new Error('Could not confirm the server session. Sign in again.');
}
export async function signOut(): Promise<void> {
  if (loggingOut) {
    await loggingOut;
    return;
  }
  ++generation;
  verification = undefined;
  authenticated = false;
  resetFeatures();
  setToolPreferenceUser('');
  capabilities.value = { global: {}, servers: {} };
  loggingOut = api.auth.logout();
  try {
    await loggingOut;
  } finally {
    loggingOut = undefined;
  }
}
