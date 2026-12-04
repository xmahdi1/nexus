import { shallowRef } from 'vue';

export interface FeatureFlags {
  ansible: boolean;
  managedAnsible?: boolean;
  managedVault?: boolean;
  github: boolean;
  automation: boolean;
  backups: boolean;
  vault: boolean;
  inventory: boolean;
  jobSupervision: boolean;
  operationSupervision: boolean;
}
export type FeatureInput = Omit<FeatureFlags, 'ansible' | 'github'> &
  Partial<Pick<FeatureFlags, 'ansible' | 'github'>>;
const disabled: FeatureFlags = {
  ansible: false,
  github: false,
  automation: false,
  backups: false,
  vault: false,
  inventory: false,
  jobSupervision: false,
  operationSupervision: false,
};
export const featureFlags = shallowRef<FeatureFlags>({ ...disabled });
let generation = 0,
  managedRevision = 0,
  session = 0;

export function featureSession() {
  return session;
}

export function resetFeatures() {
  generation++;
  session++;
  managedRevision = 0;
  featureFlags.value = { ...disabled };
}

export function beginFeatureRead() {
  return ++generation;
}
export function finishFeatureRead(ticket: number, input: FeatureInput) {
  if (ticket === generation) {
    const ansible = (input.ansible ?? input.automation) === true;
    const github = (input.github ?? input.automation) === true;
    featureFlags.value = {
      ...(input.managedAnsible === true ? { managedAnsible: true } : {}),
      ...(input.managedVault === true ? { managedVault: true } : {}),
      ansible,
      github,
      automation: ansible || github,
      backups: input.backups === true,
      vault: input.vault === true,
      inventory: input.inventory === true,
      jobSupervision: input.jobSupervision === true,
      operationSupervision: input.operationSupervision === true,
    };
  }
  return featureFlags.value;
}
export function failFeatureRead(ticket: number) {
  if (ticket === generation) featureFlags.value = { ...disabled };
}
export function applyToolSettings(
  revision: number,
  values: Record<string, boolean>,
  expectedSession = session,
  readTicket?: number,
  managedAnsible?: boolean,
  managedVault?: boolean,
) {
  if (
    expectedSession !== session ||
    (readTicket !== undefined && readTicket !== generation) ||
    revision < managedRevision
  )
    return;
  managedRevision = revision;
  finishFeatureRead(++generation, {
    ...disabled,
    ...values,
    managedAnsible: managedAnsible ?? featureFlags.value.managedAnsible,
    managedVault: managedVault ?? featureFlags.value.managedVault,
    automation: values.ansible === true || values.github === true,
  });
}
