import assert from 'node:assert/strict';
import { mkdtemp, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createAdapterFactory, openStateDatabase } from './adapter.js';

function harness() {
  let clock = 1_000_000;
  const db = openStateDatabase(':memory:');
  const Adapter = createAdapterFactory(db, { now: () => clock });
  return { Adapter, advance: (ms) => { clock += ms; }, db };
}

test('round-trips a payload', async () => {
  const { Adapter } = harness();
  const codes = new Adapter('AuthorizationCode');
  await codes.upsert('abc', { accountId: 'usr_1', scope: 'openid' }, 600);
  assert.deepEqual(await codes.find('abc'), { accountId: 'usr_1', scope: 'openid' });
});

test('models are isolated from each other', async () => {
  const { Adapter } = harness();
  await new Adapter('Session').upsert('same-id', { kind: 'session' }, 600);
  await new Adapter('AccessToken').upsert('same-id', { kind: 'token' }, 600);
  assert.deepEqual((await new Adapter('Session').find('same-id')).kind, 'session');
  assert.deepEqual((await new Adapter('AccessToken').find('same-id')).kind, 'token');
});

test('an expired row reads as a miss even before pruning', async () => {
  const { Adapter, advance } = harness();
  const codes = new Adapter('AuthorizationCode');
  await codes.upsert('abc', { accountId: 'usr_1' }, 600);
  advance(599_000);
  assert.ok(await codes.find('abc'), 'still inside its lifetime');
  advance(2_000);
  assert.equal(await codes.find('abc'), undefined, 'past expiry');
});

test('a payload with no expiry does not expire', async () => {
  const { Adapter, advance } = harness();
  const grants = new Adapter('Grant');
  await grants.upsert('g1', { accountId: 'usr_1' }, undefined);
  advance(10 * 365 * 24 * 3600 * 1000);
  assert.ok(await grants.find('g1'));
});

test('consume marks the row without deleting it', async () => {
  const { Adapter } = harness();
  const codes = new Adapter('AuthorizationCode');
  await codes.upsert('abc', { accountId: 'usr_1' }, 600);
  await codes.consume('abc');
  const found = await codes.find('abc');
  assert.ok(found, 'replay detection needs the row to survive');
  assert.equal(typeof found.consumed, 'number');
});

test('upsert overwrites payload and clears a previous consume', async () => {
  const { Adapter } = harness();
  const codes = new Adapter('AuthorizationCode');
  await codes.upsert('abc', { v: 1 }, 600);
  await codes.consume('abc');
  await codes.upsert('abc', { v: 2 }, 600);
  const found = await codes.find('abc');
  assert.equal(found.v, 2);
  assert.equal('consumed' in found, false);
});

test('destroy removes the row', async () => {
  const { Adapter } = harness();
  const tokens = new Adapter('AccessToken');
  await tokens.upsert('t1', { accountId: 'usr_1' }, 600);
  await tokens.destroy('t1');
  assert.equal(await tokens.find('t1'), undefined);
});

test('revokeByGrantId clears every model sharing that grant', async () => {
  const { Adapter } = harness();
  const tokens = new Adapter('AccessToken');
  const refresh = new Adapter('RefreshToken');
  const other = new Adapter('AccessToken');
  await tokens.upsert('t1', { grantId: 'g1' }, 600);
  await refresh.upsert('r1', { grantId: 'g1' }, 600);
  await other.upsert('t2', { grantId: 'g2' }, 600);

  await tokens.revokeByGrantId('g1');
  assert.equal(await tokens.find('t1'), undefined);
  assert.equal(await refresh.find('r1'), undefined);
  assert.ok(await other.find('t2'), 'a different grant is untouched');
});

test('findByUid and findByUserCode use their own indexes', async () => {
  const { Adapter } = harness();
  const sessions = new Adapter('Session');
  await sessions.upsert('s1', { uid: 'uid-1', accountId: 'usr_1' }, 600);
  assert.equal((await sessions.findByUid('uid-1')).accountId, 'usr_1');
  assert.equal(await sessions.findByUid('nope'), undefined);

  const device = new Adapter('DeviceCode');
  await device.upsert('d1', { userCode: 'WXYZ-1234' }, 600);
  assert.equal((await device.findByUserCode('WXYZ-1234')).userCode, 'WXYZ-1234');
  assert.equal(await device.findByUserCode('nope'), undefined);
});

test('prune drops only expired rows', async () => {
  const { Adapter, advance } = harness();
  const codes = new Adapter('AuthorizationCode');
  await codes.upsert('short', { v: 1 }, 60);
  await codes.upsert('long', { v: 2 }, 6000);
  await codes.upsert('forever', { v: 3 }, undefined);
  advance(61_000);
  assert.equal(Adapter.prune(), 1);
  assert.equal(await codes.find('short'), undefined);
  assert.ok(await codes.find('long'));
  assert.ok(await codes.find('forever'));
});

test('state survives closing and reopening the database file', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ks-db-'));
  const file = join(dir, 'nested', 'state.db');

  const db1 = openStateDatabase(file);
  const A1 = createAdapterFactory(db1);
  await new A1('Session').upsert('s1', { accountId: 'usr_michael' }, 3600);
  db1.close();

  const db2 = openStateDatabase(file);
  const A2 = createAdapterFactory(db2);
  const found = await new A2('Session').find('s1');
  assert.equal(found.accountId, 'usr_michael', 'a restart must not drop sessions');
  db2.close();

  assert.ok((await readdir(join(dir, 'nested'))).includes('state.db'));
});

test('the state file is not world-readable', async () => {
  const { stat } = await import('node:fs/promises');
  const dir = await mkdtemp(join(tmpdir(), 'ks-perm-'));
  const file = join(dir, 'state.db');
  const db = openStateDatabase(file);
  const A = createAdapterFactory(db);
  await new A('Session').upsert('s1', { accountId: 'usr_1' }, 600);
  db.close();
  const mode = (await stat(file)).mode & 0o777;
  assert.equal(mode, 0o600, `expected 0600, got ${mode.toString(8)}`);
});
