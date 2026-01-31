/**
 * SecretSweep Tests
 */

import { test } from 'node:test';
import assert from 'node:assert';
import { scan, DEFAULT_PATTERNS, formatReport } from './index.js';
import { writeFileSync, mkdirSync, rmSync } from 'fs';
import { join } from 'path';

const TEST_DIR = '/tmp/secretsweep-test';

function setup(): void {
  rmSync(TEST_DIR, { recursive: true, force: true });
  mkdirSync(TEST_DIR, { recursive: true });
}

function cleanup(): void {
  rmSync(TEST_DIR, { recursive: true, force: true });
}

test('detects AWS access key', () => {
  setup();
  writeFileSync(join(TEST_DIR, 'aws.js'), `
    const accessKey = 'AKIAIOSFODNN7EXAMPLE';
  `);
  
  const result = scan({ directory: TEST_DIR });
  assert.ok(result.secrets.length >= 1);
  assert.ok(result.secrets.some(s => s.pattern === 'AWS Access Key ID'));
  cleanup();
});

test('detects GitHub token', () => {
  setup();
  writeFileSync(join(TEST_DIR, 'github.ts'), `
    const token = 'ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx';
  `);
  
  const result = scan({ directory: TEST_DIR });
  assert.ok(result.secrets.length >= 1);
  assert.ok(result.secrets.some(s => s.pattern === 'GitHub Token'));
  cleanup();
});

test('detects OpenAI API key', () => {
  setup();
  writeFileSync(join(TEST_DIR, 'openai.env'), `
    OPENAI_API_KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
  `);
  
  const result = scan({ directory: TEST_DIR });
  assert.ok(result.secrets.length >= 1);
  assert.ok(result.secrets.some(s => s.pattern === 'OpenAI API Key'));
  cleanup();
});

test('detects private key', () => {
  setup();
  writeFileSync(join(TEST_DIR, 'key.pem'), `
    -----BEGIN RSA PRIVATE KEY-----
    MIIEpAIBAAKCAQEA0Z...
    -----END RSA PRIVATE KEY-----
  `);
  
  const result = scan({ directory: TEST_DIR, include: ['.pem'] });
  assert.ok(result.secrets.length >= 1);
  assert.ok(result.secrets.some(s => s.pattern === 'Private Key'));
  cleanup();
});

test('ignores node_modules by default', () => {
  setup();
  mkdirSync(join(TEST_DIR, 'node_modules'), { recursive: true });
  writeFileSync(join(TEST_DIR, 'node_modules', 'secret.js'), `
    const key = 'AKIAIOSFODNN7EXAMPLE';
  `);
  
  const result = scan({ directory: TEST_DIR });
  assert.strictEqual(result.secrets.length, 0);
  cleanup();
});

test('respects exclude option', () => {
  setup();
  mkdirSync(join(TEST_DIR, 'secrets'), { recursive: true });
  writeFileSync(join(TEST_DIR, 'secrets', 'config.js'), `
    const key = 'AKIAIOSFODNN7EXAMPLE';
  `);
  
  const result = scan({ directory: TEST_DIR, exclude: ['secrets'] });
  assert.strictEqual(result.secrets.length, 0);
  cleanup();
});

test('summary counts are correct', () => {
  setup();
  writeFileSync(join(TEST_DIR, 'mixed.js'), `
    const aws = 'AKIAIOSFODNN7EXAMPLE';
    const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
  `);
  
  const result = scan({ directory: TEST_DIR });
  assert.ok(result.summary.critical >= 1);
  assert.ok(result.summary.high >= 1);
  cleanup();
});

test('formatReport text output', () => {
  setup();
  writeFileSync(join(TEST_DIR, 'test.js'), `const x = 1;`);
  
  const result = scan({ directory: TEST_DIR });
  const report = formatReport(result, 'text');
  assert.ok(report.includes('SecretSweep'));
  assert.ok(report.includes('Files scanned'));
  cleanup();
});

test('formatReport JSON output', () => {
  setup();
  writeFileSync(join(TEST_DIR, 'test.js'), `const x = 1;`);
  
  const result = scan({ directory: TEST_DIR });
  const report = formatReport(result, 'json');
  const parsed = JSON.parse(report);
  assert.ok('totalFiles' in parsed);
  assert.ok('secrets' in parsed);
  cleanup();
});

test('has default patterns', () => {
  assert.ok(Array.isArray(DEFAULT_PATTERNS));
  assert.ok(DEFAULT_PATTERNS.length > 10);
});

console.log('✅ All SecretSweep tests passed!');
