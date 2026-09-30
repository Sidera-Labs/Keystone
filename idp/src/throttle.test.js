import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createThrottle, loginKeys } from './throttle.js';

function clock(start = 1_000_000) {
  let t = start;
  return { now: () => t, advance: (ms) => { t += ms; } };
}

test('locks out after the configured number of failures', () => {
  const c = clock();
  const throttle = createThrottle({ maxFailures: 3, windowMs: 60_000, lockoutMs: 60_000, now: c.now });
  const keys = ['ip:1.2.3.4'];

  for (let i = 0; i < 2; i++) {
    assert.equal(throttle.check(keys).allowed, true);
    throttle.recordFailure(keys);
  }
  assert.equal(throttle.check(keys).allowed, true, 'still open just below the limit');

  throttle.recordFailure(keys);
  const blocked = throttle.check(keys);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSec > 0 && blocked.retryAfterSec <= 60);
});

test('lockout expires', () => {
  const c = clock();
  const throttle = createThrottle({ maxFailures: 1, lockoutMs: 60_000, now: c.now });
  throttle.recordFailure(['ip:a']);
  assert.equal(throttle.check(['ip:a']).allowed, false);
  c.advance(60_001);
  assert.equal(throttle.check(['ip:a']).allowed, true);
});

test('failures outside the window are forgiven', () => {
  const c = clock();
  const throttle = createThrottle({ maxFailures: 3, windowMs: 60_000, now: c.now });
  throttle.recordFailure(['ip:a']);
  throttle.recordFailure(['ip:a']);
  c.advance(60_001);
  throttle.recordFailure(['ip:a']);
  assert.equal(throttle.check(['ip:a']).allowed, true, 'counter restarted, not at 3');
});

test('a locked username blocks even from a fresh IP', () => {
  const c = clock();
  const throttle = createThrottle({ maxFailures: 2, now: c.now });
  throttle.recordFailure(loginKeys({ ip: '1.1.1.1', username: 'michael' }));
  throttle.recordFailure(loginKeys({ ip: '2.2.2.2', username: 'michael' }));
  assert.equal(throttle.check(loginKeys({ ip: '3.3.3.3', username: 'michael' })).allowed, false);
  assert.equal(throttle.check(loginKeys({ ip: '3.3.3.3', username: 'someone' })).allowed, true);
});

test('a successful login clears the tally', () => {
  const c = clock();
  const throttle = createThrottle({ maxFailures: 3, now: c.now });
  const keys = loginKeys({ ip: '1.1.1.1', username: 'michael' });
  throttle.recordFailure(keys);
  throttle.recordFailure(keys);
  throttle.reset(keys);
  throttle.recordFailure(keys);
  throttle.recordFailure(keys);
  assert.equal(throttle.check(keys).allowed, true, 'reset means 2 more failures is not 4');
});

test('reset does not lift an active lockout', () => {
  const c = clock();
  const throttle = createThrottle({ maxFailures: 1, lockoutMs: 60_000, now: c.now });
  const keys = ['ip:a'];
  throttle.recordFailure(keys);
  throttle.reset(keys);
  assert.equal(throttle.check(keys).allowed, false);
});

test('memory stays bounded under a flood of distinct usernames', () => {
  const c = clock();
  const throttle = createThrottle({ maxKeys: 50, now: c.now });
  for (let i = 0; i < 500; i++) {
    throttle.recordFailure(loginKeys({ ip: '1.1.1.1', username: `user${i}` }));
  }
  assert.ok(throttle.size <= 51, `expected bounded map, got ${throttle.size}`);
});

test('login keys are case-folded and length-capped', () => {
  assert.deepEqual(loginKeys({ ip: '1.1.1.1', username: 'Michael' }), ['ip:1.1.1.1', 'user:michael']);
  const long = loginKeys({ ip: '1.1.1.1', username: 'x'.repeat(500) })[1];
  assert.equal(long.length, 'user:'.length + 64);
  assert.deepEqual(loginKeys({ ip: '1.1.1.1', username: '' }), ['ip:1.1.1.1']);
});
