'use strict';
// Exercise the actual web renderer against byte boundaries, including version 40.
const assert = require('node:assert/strict');
const cells = require('../../crates/alpha-cli/src/platform/keenetic/web/devices.js');
for (const size of [21,25,73,177]) {
  const bytes = Buffer.alloc(Math.ceil(size * size / 8));
  const set = [0,7,8,size-1,size,size+1,size*size-1];
  for (const i of set) bytes[i >> 3] |= 128 >> (i % 8);
  const positions = [];
  assert.ok(cells(size,bytes.toString('base64'),(x,y) => positions.push([x,y])));
  assert.deepEqual(positions,set.map(i => [i % size + 4,Math.floor(i / size) + 4]));
  assert.equal(cells(size,bytes.subarray(1).toString('base64'),assert.fail),false);
}
for (const size of [-1,0,17,22,181]) assert.equal(cells(size,'',assert.fail),false);
