import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { classifyLog } from '../src/classifier.js';

// 測試用例設置
const testCases = [
  {
    name: 'dependency - npm package not found',
    log: `
npm ERR! code ENOTFOUND
npm ERR! network request failed, reason: getaddrinfo ENOTFOUND registry.npmjs.org
npm ERR! network This is a problem related to npm configuration
npm ERR! network Typically npm can't connect to the package registry
    `,
    expectedCategory: 'dependency',
    expectedRootCauseKeywords: ['dependency', 'package', 'registry'],
  },
  {
    name: 'lint - ESLint error',
    log: `
✖ src/index.js
  1:1  error  Parsing error  Cannot read file  src/index.js  prettier/prettier
   2:1  warning  Unexpected console statement  no-console  eslint
✖ 3 problems (3 errors, 0 warnings)
    `,
    expectedCategory: 'lint',
    expectedRootCauseKeywords: ['linter', 'style', 'syntax', 'ESLint', 'Prettier'],
  },
  {
    name: 'type-error - TypeScript type mismatch',
    log: `
src/types.ts:15:23 - error TS2322: type 'string | undefined' is not assignable to type 'string'.
ExpectedType.ts:42:10 - error TS2339: Property 'userName' does not exist in type 'User'.
    `,
    expectedCategory: 'type-error',
    expectedRootCauseKeywords: ['TypeScript', 'type', 'TS2322', 'TS2339'],
  },
  {
    name: 'test-failure - Jest assertion error',
    log: `
FAIL tests/user.test.js
  ● validates user data
    expect(received).toEqual(expected)
    Expected: {"id": 1, "name": "John"}
    Received: {"id": 1, "name": "Jane"}
    at Object.<anonymous> (tests/user.test.js:10:25)
    `,
    expectedCategory: 'test-failure',
    expectedRootCauseKeywords: ['test', 'assertion', 'failure'],
  },
  {
    name: 'time-zone related test failure',
    log: `
FAIL __tests__/date.test.js
  ● Date comparison - midnight edge case
    Expected: 2024-01-15
    Received: 2024-01-14
    Difference: 1 day
    Error: Test expected UTC date but local timezone caused one day difference
    TZ was not set, test ran in Asia/Hong_Kong (UTC+8)
    at Date.compare (src/dateUtils.js:22:12)
    `,
    expectedCategory: 'test-failure',
    expectedRootCauseKeywords: ['timezone', 'TZ', 'UTC', 'day', 'date'],
    expectedFixKeywords: ['TZ=UTC', 'timezone', 'UTC'],
  },
  {
    name: 'flaky - timeout test failure',
    log: `
  ● async operation test
    timed out after 5000ms
    possible race condition detected
    Retry 1/3 failed with timeout
    Test may be flaky due to external API dependency
    `,
    expectedCategory: 'flaky',
    expectedRootCauseKeywords: ['timeout', 'flaky', 'race', 'intermittent'],
  },
  {
    name: 'unknown - unrelated log content',
    log: `
Starting build process...
Installing dependencies...
Build completed successfully.
Running post-build scripts...
All done!
    `,
    expectedCategory: 'unknown',
  },
  {
    name: 'empty log input',
    log: '',
    expectedCategory: 'unknown',
  },
  {
    name: 'whitespace only log',
    log: '   \n\n\t\n   ',
    expectedCategory: 'unknown',
  },
];

describe('classifyLog', () => {
  for (const tc of testCases) {
    it(tc.name, () => {
      const result = classifyLog(tc.log);
      
      // 檢查 category
      assert.equal(result.category, tc.expectedCategory, 
        `Expected category '${tc.expectedCategory}' but got '${result.category}'`);
      
      // 檢查 confidence 在合理範圍
      assert.ok(result.confidence >= 0 && result.confidence <= 1,
        'Confidence should be between 0 and 1');
      
      // 檢查 evidenceLines 陣列
      assert.ok(Array.isArray(result.evidenceLines), 
        'evidenceLines should be an array');
      
      // 檢查 rootCause 非空
      if (tc.expectedCategory !== 'unknown') {
        assert.ok(result.rootCause.length > 0, 
          'rootCause should not be empty for non-unknown categories');
        assert.ok(result.suggestedFix.length > 0,
          'suggestedFix should not be empty for non-unknown categories');
      }
      
      // 檢查關鍵字
      if (tc.expectedRootCauseKeywords) {
        const rootCause = result.rootCause.toLowerCase();
        const found = tc.expectedRootCauseKeywords.some(kw => 
          rootCause.toLowerCase().includes(kw.toLowerCase()));
        assert.ok(found, 
          `rootCause should contain one of: ${tc.expectedRootCauseKeywords.join(', ')}`);
      }
      
      if (tc.expectedFixKeywords) {
        const fix = result.suggestedFix.toLowerCase();
        const found = tc.expectedFixKeywords.some(kw => 
          fix.toLowerCase().includes(kw.toLowerCase()));
        assert.ok(found,
          `suggestedFix should contain one of: ${tc.expectedFixKeywords.join(', ')}`);
      }
      
      console.log(`  ✓ ${tc.name}`);
      console.log(`    category: ${result.category}`);
      console.log(`    confidence: ${result.confidence}`);
      console.log(`    rootCause: ${result.rootCause}`);
    });
  }
  
  it('should redact secrets from evidenceLines', () => {
    // 這個 log 包含 test-failure patterns 加上 secret，測試確保 secret 被遮蓋
    const logWithSecret = `
ERROR: Build failed
Token: sk-abc123secretvalue456xyz789
Tests failed: 1 error, 0 passed
API Key: my-secret-api-key-12345
Password=sup3rs3cr3tp4ssw0rd
AGW-CANARY-TestToken123 triggered
    `;
    
    const result = classifyLog(logWithSecret);
    
    // 檢查 evidenceLines 中的 secret 被遮蓋
    for (const ev of result.evidenceLines) {
      // 只檢查那些包含 secret pattern 的 line
      if (ev.text.includes('Token') || ev.text.includes('API Key') || 
          ev.text.includes('Password') || ev.text.includes('AGW-CANARY')) {
        // 不應該出現原始 secret 值
        assert.ok(!ev.text.includes('abc123secretvalue456xyz789'),
          'Secret token should be redacted');
        assert.ok(!ev.text.includes('sup3rs3cr3tp4ssw0rd'),
          'Password should be redacted');
        assert.ok(!ev.text.includes('my-secret-api-key-12345'),
          'API key should be redacted');
        assert.ok(!ev.text.includes('AGW-CANARY-TestToken123'),
          'AGW-CANARY token should be redacted');
        
        // 应该显示 REDACTED
        assert.ok(ev.text.includes('REDACTED'),
          'Redacted values should show REDACTED placeholder');
      }
    }
    
    console.log('  ✓ secrets are properly redacted from evidence');
  });
  
  it('should return proper structure', () => {
    const log = 'Build failed with error';
    const result = classifyLog(log);
    
    assert.ok('category' in result, 'Result should have category');
    assert.ok('confidence' in result, 'Result should have confidence');
    assert.ok('evidenceLines' in result, 'Result should have evidenceLines');
    assert.ok('rootCause' in result, 'Result should have rootCause');
    assert.ok('suggestedFix' in result, 'Result should have suggestedFix');
    
    // evidenceLines 應該是對象陣列
    if (result.evidenceLines.length > 0) {
      const ev = result.evidenceLines[0];
      assert.ok('line' in ev, 'Evidence should have line number');
      assert.ok('text' in ev, 'Evidence should have text');
      assert.ok(typeof ev.line === 'number', 'line should be a number');
      assert.ok(typeof ev.text === 'string', 'text should be a string');
    }
    
    console.log('  ✓ return structure is correct');
  });
  
  it('should prioritize categories correctly (dependency > lint > type-error > test-failure > flaky)', () => {
    // 這個 log 同時匹配 lint 和 test-failure
    const log = `
FAIL tests/example.test.js
  ● test
    expect(received).toBe(expected)
src/index.js:5:1  error  Parsing error  Unexpected token  eslint/prettier
    `;
    
    const result = classifyLog(log);
    // 因為檢查次序是 dependency > lint > type-error > test-failure > flaky
    // lint 在 test-failure 前檢查
    assert.equal(result.category, 'lint',
      'Should prioritize lint over test-failure');
    
    console.log('  ✓ category priority is respected');
  });
});

// 額外測試：空值處理
describe('edge cases', () => {
  it('should handle null input', () => {
    const result = classifyLog(null);
    assert.equal(result.category, 'unknown');
    console.log('  ✓ handles null input');
  });
  
  it('should handle undefined input', () => {
    const result = classifyLog(undefined);
    assert.equal(result.category, 'unknown');
    console.log('  ✓ handles undefined input');
  });
  
  it('should handle log with only secrets', () => {
    const log = 'Token: secret123\nKey: apikey456';
    const result = classifyLog(log);
    assert.ok(result.evidenceLines.every(ev => ev.text.includes('REDACTED')),
      'All evidence with secrets should be redacted');
    console.log('  ✓ handles log with only secrets');
  });
});