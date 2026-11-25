import test from 'node:test';
import assert from 'node:assert/strict';
import { isDevProfile, assertClientSecret } from './security.js';

test('only exact 1/true opt into development', () => {
  for (const value of ['', '0', 'false', 'garbage', 'yes', 'TRUE', ' 1 ', null]) {
    assert.equal(isDevProfile(value), false);
  }
  assert.equal(isDevProfile('1'), true);
  assert.equal(isDevProfile('true'), true);
});

test('production refuses known, short and low-diversity client secrets', () => {
  for (const value of ['local-demo-secret', 'changeme', 'secret', 'password', 'client-secret', 'short', 'a'.repeat(32), '01234567' + ' '.repeat(40)]) {
    assert.throws(() => assertClientSecret(value, false));
  }
});

test('production accepts a sufficiently long varied client secret', () => {
  assert.doesNotThrow(() => assertClientSecret('0123456789abcdef0123456789abcdef', false));
});

test('development permits lab secret but never empty', () => {
  assert.doesNotThrow(() => assertClientSecret('local-demo-secret', true));
  for (const dev of [true, false]) assert.throws(() => assertClientSecret('', dev));
});
