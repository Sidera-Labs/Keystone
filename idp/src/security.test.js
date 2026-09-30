import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { assertClientSecret, assertDemoPassword, trustsProxy } from './security.js';

describe('demo password denylist', () => {
  it('refuses changeme and empty', () => {
    assert.throws(() => assertDemoPassword('changeme'));
    assert.throws(() => assertDemoPassword(''));
    assert.throws(() => assertDemoPassword('password'));
    assert.throws(() => assertDemoPassword('CHANGEME'));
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

describe('proxy trust', () => {
  it('is off unless explicitly enabled', () => {
    const original = process.env.KEYSTONE_TRUST_PROXY;
    try {
      for (const value of [undefined, '', '0', 'no', 'false']) {
        if (value === undefined) delete process.env.KEYSTONE_TRUST_PROXY;
        else process.env.KEYSTONE_TRUST_PROXY = value;
        assert.equal(trustsProxy(), false, `expected false for ${JSON.stringify(value)}`);
      }
      for (const value of ['1', 'true', 'YES']) {
        process.env.KEYSTONE_TRUST_PROXY = value;
        assert.equal(trustsProxy(), true, `expected true for ${value}`);
      }
    } finally {
      if (original === undefined) delete process.env.KEYSTONE_TRUST_PROXY;
      else process.env.KEYSTONE_TRUST_PROXY = original;
    }
  });
});
