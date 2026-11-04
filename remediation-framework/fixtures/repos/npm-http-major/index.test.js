const test = require('node:test');
const assert = require('node:assert');
const {fetchIt} = require('./index');
test('fetch', () => assert.strictEqual(fetchIt('/x'), 'GET /x'));
