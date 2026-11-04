const test = require('node:test');
const assert = require('node:assert');
const {greet} = require('./index');
test('greet', () => assert.strictEqual(greet('Ada'), 'Hello Ada'));
test('greet2', () => assert.strictEqual(greet('Bob'), 'Hello Bob'));
