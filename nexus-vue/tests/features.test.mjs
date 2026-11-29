import { test } from 'node:test';
import assert from 'node:assert/strict';
import { featuresModuleURL } from './features-module.mjs';

const state = await import(featuresModuleURL);
test('live tool changes reject old replies and retain independent module availability', () => {
  state.resetFeatures();
  const legacy = {
    automation: true,
    backups: false,
    vault: false,
    inventory: false,
    jobSupervision: false,
    operationSupervision: false,
  };
  state.finishFeatureRead(state.beginFeatureRead(), legacy);
  assert.equal(state.featureFlags.value.ansible, true);
  assert.equal(state.featureFlags.value.github, true);
  const stale = state.beginFeatureRead();
  state.applyToolSettings(3, { ansible: true, github: false, inventory: true });
  state.finishFeatureRead(stale, { ...legacy, automation: false });
  assert.equal(state.featureFlags.value.ansible, true);
  assert.equal(state.featureFlags.value.github, false);
  assert.equal(state.featureFlags.value.inventory, true);
  state.applyToolSettings(2, { ansible: false, github: true });
  assert.equal(state.featureFlags.value.github, false);
  state.failFeatureRead(state.beginFeatureRead());
  assert.equal(Object.values(state.featureFlags.value).some(Boolean), false);
});

test('ending a session invalidates replies and permits restored settings revisions', () => {
  const stale = state.beginFeatureRead();
  const oldSession = state.featureSession();
  state.resetFeatures();
  state.finishFeatureRead(stale, { automation: true });
  assert.equal(state.featureFlags.value.automation, false);
  state.applyToolSettings(99, { ansible: true }, oldSession);
  assert.equal(state.featureFlags.value.ansible, false);
  state.applyToolSettings(1, { ansible: true });
  assert.equal(state.featureFlags.value.ansible, true);
});
