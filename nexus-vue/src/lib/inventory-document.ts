import type { InventoryDocumentMetadata, InventoryDocumentNotes, InventoryDocumentSections } from './api';

export const documentMetadataFields = [
  { key: 'summary', label: 'Summary', limit: 512 },
  { key: 'purpose', label: 'Purpose', limit: 4096 },
  { key: 'owner', label: 'Owner', limit: 128 },
  { key: 'environment', label: 'Environment', limit: 128 },
  { key: 'tags', label: 'Tags', limit: 512 },
] as const;

export function documentMetadata(value?: Partial<InventoryDocumentMetadata>): InventoryDocumentMetadata {
  return {
    summary: value?.summary ?? '',
    purpose: value?.purpose ?? '',
    owner: value?.owner ?? '',
    environment: value?.environment ?? '',
    tags: value?.tags ?? '',
  };
}

export const documentSectionFields = [
  { key: 'accessNotes', label: 'Access notes' },
  { key: 'maintenanceWindows', label: 'Maintenance windows' },
  { key: 'knownIssues', label: 'Known issues' },
  { key: 'disasterRecovery', label: 'Disaster recovery' },
] as const;

export function documentSections(value?: Partial<InventoryDocumentSections>): InventoryDocumentSections {
  return {
    accessNotes: value?.accessNotes ?? '',
    maintenanceWindows: value?.maintenanceWindows ?? '',
    knownIssues: value?.knownIssues ?? '',
    disasterRecovery: value?.disasterRecovery ?? '',
  };
}

export function manualDocumentText(value: Omit<InventoryDocumentNotes, 'revision'>) {
  const metadata = documentMetadata(value.metadata);
  const lines = documentMetadataFields
    .filter((field) => metadata[field.key] !== '')
    .map((field) => `${field.label}: ${metadata[field.key]}`);
  const sections = documentSections(value.sections);
  const body = lines.length ? lines.join('\n') + '\n\n' + value.notes : value.notes;
  const additional = documentSectionFields
    .filter(({ key }) => sections[key] !== '')
    .map(({ key, label }) => `${label}\n${sections[key]}`);
  return additional.length ? [body, ...additional].filter(Boolean).join('\n\n') : body;
}
