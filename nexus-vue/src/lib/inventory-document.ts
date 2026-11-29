import type { InventoryDocumentMetadata } from './api';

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

export function manualDocumentText(value: { notes: string; metadata?: InventoryDocumentMetadata }) {
  const metadata = documentMetadata(value.metadata);
  const lines = documentMetadataFields
    .filter((field) => metadata[field.key] !== '')
    .map((field) => `${field.label}: ${metadata[field.key]}`);
  return lines.length ? lines.join('\n') + '\n\n' + value.notes : value.notes;
}
