import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const lock = JSON.parse(readFileSync(new URL('../package-lock.json', import.meta.url)));
const floors = { 'proxy-addr': [2, 0, 8], 'body-parser': [1, 20, 9], qs: [6, 17, 1] };

for (const [name, floor] of Object.entries(floors)) {
  test(`every locked ${name} copy is at or above the patched floor`, () => {
    const copies = Object.entries(lock.packages).filter(([path]) => path.endsWith(`node_modules/${name}`));
    assert.ok(copies.length > 0, `${name} must be present in the lockfile`);
    for (const [path, { version }] of copies) {
      const actual = version.split('.').map(Number);
      const firstDifference = actual.findIndex((part, i) => part !== floor[i]);
      assert.ok(firstDifference === -1 || actual[firstDifference] > floor[firstDifference], `${path}: ${version}`);
    }
  });
}
