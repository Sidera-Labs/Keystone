import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  assertClientSecret,
  assertDemoPassword,
  isDeniedPassword,
} from './security.js';

describe('demo password denylist', () => {
  it('refuses changeme and empty', () => {
    assert.throws(() => assertDemoPassword('changeme'));
    assert.throws(() => assertDemoPassword(''));
    assert.throws(() => assertDemoPassword('password'));
    assert.equal(isDeniedPassword('changeme'), true);
  });

  it('accepts an operator-set password', () => {
    assert.doesNotThrow(() => assertDemoPassword('correct-horse-lab-only'));
  });
});

describe('demo client secret denylist', () => {
  it('refuses local-demo-secret outside KEYSTONE_DEV', () => {
    assert.throws(() => assertClientSecret('local-demo-secret', { dev: false }));
  });

  it('allows local-demo-secret only on the labeled local-dev profile', () => {
    assert.doesNotThrow(() => assertClientSecret('local-demo-secret', { dev: true }));
  });
});
