<script setup lang="ts">
import { computed, ref } from 'vue';
import { ArrowDown, ArrowUp, GripVertical, Trash2 } from '@lucide/vue';
import {
  buildAppWorkflow,
  testStageLabels,
  validCheckDirectory,
  type PipelineCheck,
  type TestStage,
} from '@/lib/app-pipeline';
import Button from '@/components/ui/Button.vue';
import Input from '@/components/ui/Input.vue';

const props = defineProps<{
  endpoint: string;
  target: string;
  repository: string;
  branch: string;
  workflow: string;
  requireAttestation: boolean;
  draft: { revision: number; checks: PipelineCheck[] };
  busy: boolean;
}>();
const emit = defineEmits<{ save: [checks: PipelineCheck[]] }>();
const checks = ref(props.draft.checks.map((check, index) => ({ ...check, id: index + 1 })));
const dragged = ref<number>();
const nextStage = ref<TestStage>('node');
const announcement = ref('');
let nextId = checks.value.length + 1;

const yaml = computed(() => buildAppWorkflow(props, checks.value));

function add() {
  if (props.busy || checks.value.length >= 8) return;
  checks.value.push({ id: nextId++, kind: nextStage.value, directory: '.' });
  announcement.value = testStageLabels[nextStage.value] + ' added.';
}

function move(from: number, to: number) {
  if (from === to || from < 0 || to < 0 || from >= checks.value.length || to >= checks.value.length) return;
  const [stage] = checks.value.splice(from, 1);
  checks.value.splice(to, 0, stage!);
  announcement.value = `${testStageLabels[stage!.kind]} moved to position ${to + 1}.`;
}

function drag(event: DragEvent, index: number) {
  if (props.busy || !event.dataTransfer) return;
  dragged.value = index;
  event.dataTransfer.effectAllowed = 'move';
  event.dataTransfer.setData('text/plain', String(index + 1));
}

function drop(index: number) {
  if (dragged.value !== undefined) move(dragged.value, index);
  dragged.value = undefined;
}

function download() {
  if (!yaml.value) return;
  const objectURL = URL.createObjectURL(new Blob([yaml.value], { type: 'application/yaml' }));
  const link = document.createElement('a');
  link.href = objectURL;
  link.download = props.workflow.split('/').at(-1) || 'nexus-app.yml';
  link.click();
  setTimeout(() => URL.revokeObjectURL(objectURL), 1000);
}
</script>

<template>
  <section aria-label="App pipeline builder" class="space-y-4 rounded-xl border p-4">
    <div class="space-y-1">
      <h3 class="font-medium">Pipeline builder</h3>
      <p class="text-sm text-muted-foreground">
        Arrange the checks, then download the GitHub Actions workflow.
      </p>
    </div>

    <div class="grid gap-4 md:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
      <div class="space-y-2 rounded-lg border p-3">
        <h4 class="text-sm font-medium">GitHub Actions</h4>
        <p class="rounded border bg-muted/40 px-3 py-2 text-sm">Check out source</p>
        <ol class="space-y-2" aria-label="Pipeline checks">
          <li
            v-for="(check, index) in checks"
            :key="check.id"
            class="rounded border p-2"
            :class="{ 'border-primary': dragged === index }"
            @dragover.prevent
            @drop.prevent="drop(index)"
          >
            <div class="flex flex-wrap items-center gap-1">
              <button
                type="button"
                :draggable="!busy"
                :disabled="busy"
                :aria-label="'Drag ' + testStageLabels[check.kind]"
                class="cursor-grab rounded p-1 text-muted-foreground"
                @dragstart="drag($event, index)"
                @dragend="dragged = undefined"
              >
                <GripVertical class="size-4" aria-hidden="true" />
              </button>
              <span class="mr-auto text-sm">{{ testStageLabels[check.kind] }}</span>
              <Button
                variant="ghost"
                size="icon"
                :aria-label="'Move ' + testStageLabels[check.kind] + ' up'"
                :disabled="busy || index === 0"
                @click="move(index, index - 1)"
              >
                <ArrowUp class="size-4" aria-hidden="true" />
              </Button>
              <Button
                variant="ghost"
                size="icon"
                :aria-label="'Move ' + testStageLabels[check.kind] + ' down'"
                :disabled="busy || index === checks.length - 1"
                @click="move(index, index + 1)"
              >
                <ArrowDown class="size-4" aria-hidden="true" />
              </Button>
              <Button
                variant="ghost"
                size="icon"
                :aria-label="'Remove ' + testStageLabels[check.kind]"
                :disabled="busy"
                @click="checks.splice(index, 1)"
              >
                <Trash2 class="size-4" aria-hidden="true" />
              </Button>
            </div>
            <label class="block text-xs text-muted-foreground">
              Working directory
              <Input
                v-model.trim="check.directory"
                :disabled="busy"
                class="mt-1"
                :aria-invalid="!validCheckDirectory(check.directory)"
              />
            </label>
          </li>
        </ol>
        <div class="flex flex-wrap items-center gap-2">
          <select
            v-model="nextStage"
            aria-label="Check to add"
            :disabled="busy"
            class="rounded border bg-background p-2 text-sm"
          >
            <option v-for="(label, kind) in testStageLabels" :key="kind" :value="kind">{{ label }}</option>
          </select>
          <Button variant="outline" :disabled="busy || checks.length >= 8" @click="add">Add check</Button>
        </div>
        <p class="rounded border bg-muted/40 px-3 py-2 text-sm">Build and push image</p>
        <p class="rounded border bg-muted/40 px-3 py-2 text-sm">Submit image to Nexus</p>
      </div>
      <div class="space-y-2 rounded-lg border p-3">
        <h4 class="text-sm font-medium">Nexus</h4>
        <p
          v-for="stage in ['Review and approve', 'Deploy approved image', 'Verify rollout']"
          :key="stage"
          class="rounded border bg-muted/40 px-3 py-2 text-sm"
        >
          {{ stage }}
        </p>
      </div>
    </div>

    <p class="sr-only" aria-live="polite">{{ announcement }}</p>
    <p v-if="!yaml" role="status" class="text-sm">Add a valid check to generate the workflow.</p>
    <div v-else class="space-y-2">
      <p class="break-all text-sm">
        Save the workflow as <code>{{ workflow }}</code> on <strong>{{ branch }}</strong>. The publish job
        uses the configured GHCR repository and builds the root Dockerfile.
      </p>
      <textarea
        aria-label="Generated GitHub workflow"
        class="min-h-36 w-full rounded border bg-background p-2 font-mono text-xs"
        :value="yaml"
        readonly
        spellcheck="false"
      />
      <div class="flex flex-wrap items-center gap-2">
        <Button
          :disabled="busy"
          @click="
            emit(
              'save',
              checks.map(({ kind, directory }) => ({ kind, directory })),
            )
          "
          >Save draft</Button
        >
        <Button variant="outline" @click="download">Download workflow</Button>
        <span v-if="draft.revision" class="text-sm text-muted-foreground"
          >Saved revision {{ draft.revision }}</span
        >
      </div>
    </div>
  </section>
</template>
