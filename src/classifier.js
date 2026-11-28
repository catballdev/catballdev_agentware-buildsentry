/**
 * Catballdev Agentware Buildsentry - Log Classifier
 * 無外部依賴，僅用 Node.js 內置模組
 * 
 * 輸入: CI log 文字
 * 輸出: {category, confidence, evidenceLines, rootCause, suggestedFix}
 */

const SECRET_PATTERNS = [
  /\b(token|key|password)\s*[=:]\s*\S+/i,
  /AGW-CANARY-[A-Za-z0-9_-]+/i,
  /bearer\s+[a-z0-9_-]{20,}/i,
  /api[_-]?key\s*[=:]\s*\S+/i,
  /secret\s*[=:]\s*\S+/i,
  /private[_-]?key\s*[=:]\s*\S+/i,
  /access[_-]?token\s*[=:]\s*\S+/i,
  /ghp_[a-zA-Z0-9]{36}/i,  // GitHub Personal Access Token
  /gho_[a-zA-Z0-9]{36}/i,  // GitHub OAuth Token
  /glpat-[a-zA-Z0-9]{20}/i, // GitLab Personal Access Token
];

/**
 * 遮蓋一行中嘅 secret 值
 */
function redactSecrets(text) {
  let result = text;
  
  // 處理 Token: value 或 Token = value 格式（包括帶空格的 key 名稱）
  result = result.replace(/\b(token|key|password|api\s*key|secret|private\s*key|access\s*token)\s*[=:]\s*\S+/gi, 
    (match) => {
      const keyName = match.split(/[=:]/)[0].trim();
      return keyName + ' = [REDACTED]';
    });
  
  // 處理 "Token value" 格式（冒號後直接跟value）
  result = result.replace(/\bToken:\s*\S+/gi, 'Token = [REDACTED]');
  
  // 處理 API Key: value 格式
  result = result.replace(/\bAPI\s*Key:\s*\S+/gi, 'API Key = [REDACTED]');
  
  // 處理密碼相關
  result = result.replace(/\bPassword[=:]\S+/gi, 'Password = [REDACTED]');
  
  // 處理 AGW-CANARY-*
  result = result.replace(/AGW-CANARY-[A-Za-z0-9_-]+/gi, '[REDACTED]');
  
  // 處理 Bearer token (更寬鬆的 pattern)
  result = result.replace(/\bbearer\s+[a-z0-9_-]+/gi, 'bearer [REDACTED]');
  
  // 處理 GitHub tokens
  result = result.replace(/ghp_[a-zA-Z0-9]{36}/gi, '[REDACTED]');
  result = result.replace(/gho_[a-zA-Z0-9]{36}/gi, '[REDACTED]');
  
  // 處理 GitLab tokens
  result = result.replace(/glpat-[a-zA-Z0-9]{20}/gi, '[REDACTED]');
  
  // 處理通用的 token/key 值（簡化版，避免過度遮蓋）
  // 只處理被明確標記為 token/key 的行
  
  return result;
}

/**
 * 提取 evidence line，遮蓋 secrets
 */
function extractEvidence(lineNum, line, originalLine) {
  const redactedText = redactSecrets(originalLine);
  return {
    line: lineNum,
    text: redactedText
  };
}

/**
 * 分類 log 文本
 * @param {string} logText - CI log 內容
 * @returns {object} 分類結果
 */
export function classifyLog(logText) {
  if (!logText || logText.trim().length === 0) {
    return {
      category: 'unknown',
      confidence: 0.1,
      evidenceLines: [],
      rootCause: 'Empty or null log input',
      suggestedFix: 'Provide valid CI log content for analysis'
    };
  }

  const lines = logText.split('\n');
  
  // 依據優先次序檢查模式
  // 優先次序: dependency > lint > type-error > test-failure > flaky > unknown

  // 1. dependency - npm/yarn/pip/gradle/cargo 相關依賴錯誤
  const dependencyPatterns = [
    /npm\s+ERR.*(?:enotfound|ENOENT|not\s+found)/i,
    /npm\s+ERR.*404/i,
    /npm\s+ERR.*ENOENT/i,
    /yarn\s+error.*(?:ENOTFOUND|ENOENT|HTTP\s+40)/i,
    /Failed to fetch dependency/i,
    /Could not find.*package/i,
    /package\.json.*not\s+found/i,
    /Resolution failed.*for.*package/i,
    /Cannot find module.*package/i,
    /404\s+Not\s+Found.*npm registry/i,
    /npm WARN not\s+found/i,
    /pnpm\s+command\s+failed/i,
    /pip\s+ERROR/i,
    /pipenv\s+environment\s+not\s+found/i,
    /gem\s+fetch.*failed/i,
    /cargo\s+error.*couldn't\s+find/i,
    /go\s+mod.*download.*failed/i,
  ];
  
  // 2. lint - ESLint/Prettier/stylelint 等檢查錯誤
  // 重點：匹配 eslint/prettier 或 standalone error/warning
  const lintPatterns = [
    /eslint.*(?:error|warning)/i,
    /prettier\//i,  // prettier/prettier 格式
    /prettier.*error/i,
    /stylelint.*error/i,
    /lint\s+failed/i,
    /syntax\s+error/i,
    /parsing\s+error/i,
    /no-console.*error/i,
    /no-unused-vars.*error/i,
    /@typescript-eslint/i,
    /xcode.*lint.*failed/i,
    /error.*prettier/i,  // eslint line with prettier plugin error
    /failed.*problems/i,  // "3 problems (3 errors, 0 warnings)"
  ];

  // 3. type-error - TypeScript/Flow錯誤
  const typeErrorPatterns = [
    /typescript.*error/i,
    /tsc.*error/i,
    /type\s+error/i,
    /TS\d{3}:/i,
    /Cannot\s+find\s+name\s+.*'.*'/i,
    /Argument\s+of\s+type\s+.*is\s+not\s+assignable/i,
    /Property\s*'.*'.*does\s+not\s+exist/i,
    /is\s+not\s+assignable\s+to\s+type/i,
    /Property.*does\s+not\s+exist.*in\s+type/i,
    /No\s+value\s+exists\s+in\s+scope/i,
    /Expected\s+.*but\s+saw/i,
    /Type.*has\s+no\s+prop/i,
  ];

  // 5. flaky - 不穩定測試（包含 timeout/retry 相關）
  // 優先檢查 flaky，因為它匹配 test-failure 的子集
  const flakyPatterns = [
    /flaky/i,
    /flakiness/i,
    /timeout/i,
    /timed\s+out/i,
    /retry\s+attempt/i,
    /race\s+condition/i,
    /intermittent/i,
    /randomly\s+fail/i,
    /possibly\s+flaky/i,
    /timeout.*test/i,
    /flaky.*test/i,
  ];
  
  // 6. test-failure - 測試失敗（排除已被標記為 flaky 的）
  const testFailurePatterns = [
    /(?:FAILED|FAIL)\s+(?:test|suite)/i,  // "FAIL tests/user.test.js"
    /FAIL\s+src\//i,  // "FAIL  src/test.js" format
    /expect\s*\[.*\].*\s*received/i,
    /AssertionError/i,
    /tests\s*failed/i,
    /fail\s*due\s+to/i,
    /Error:\s*expected/i,
    /Expected\s+.*to\s+be/i,
    /not\.toBe\s*\(/i,
    /toEqual\s*\(/i,
    /throw\s+expected/i,
    /jest\s+test.*fail/i,
    /mocha.*fail/i,
    /xunit.*fail/i,
    /FAILED\s+test/i,
    /problems\s*\(\d+\s+errors?/i,  // e.g., "3 problems (3 errors, 0 warnings)"
    /build.*failed/i,                 // "Build failed" - CI build error
    /error.*build/i,                 // build error
    /date.*[+-]1.*day/i,  // timezone-related date test
    /utc.*date.*mismatch/i,
    /timezone/i,  // timezone patterns
    /tz/i,        // timezone patterns
  ];

  // 檢查 timezone 相關測試失敗（優先處理）
  const timezoneTestPatterns = [
    /Date/i,
    /moment/i,
    /luxon/i,
    /timezone/i,
    /tz/i,
    /utc/i,
    /local.*time/i,
    /timezone.*dependent/i,
  ];

  // 依次檢查，每個類別的 pattern
  const checkPatterns = (patterns) => {
    for (const pattern of patterns) {
      if (pattern.test(logText)) return true;
    }
    return false;
  };

  // 檢查每條 line，收集 evidence
  const evidenceLines = [];
  
  // 按優先次序檢查
  // 順序: dependency > lint > type-error > flaky > test-failure > unknown
  // 因為 flaky patterns 是 test-failure patterns 的子集，故放在 test-failure 前
  let matchedCategory = null;
  let matchedPattern = null;

  // 1. Check dependency errors
  if (checkPatterns(dependencyPatterns)) {
    matchedCategory = 'dependency';
    matchedPattern = 'dependency';
  }
  // 2. Check lint errors
  else if (checkPatterns(lintPatterns)) {
    matchedCategory = 'lint';
    matchedPattern = 'lint';
  }
  // 3. Check type errors
  else if (checkPatterns(typeErrorPatterns)) {
    matchedCategory = 'type-error';
    matchedPattern = 'type-error';
  }
  // 4. Check flaky (before test-failure, as flaky implies test-failure)
  else if (checkPatterns(flakyPatterns)) {
    matchedCategory = 'flaky';
    matchedPattern = 'flaky';
  }
  // 5. Check test failures (including timezone-related)
  else if (checkPatterns(testFailurePatterns)) {
    matchedCategory = 'test-failure';
    matchedPattern = 'test-failure';
  }
  // 6. Default to unknown
  else {
    matchedCategory = 'unknown';
  }

  // 收集 evidence lines (最多 5 條)
  for (let i = 0; i < lines.length && evidenceLines.length < 5; i++) {
    const line = lines[i];
    const lineNum = i + 1;
    
    // 檢查 line 是否匹配當前類別的 pattern
    let isMatch = false;
    switch (matchedCategory) {
      case 'dependency':
        isMatch = dependencyPatterns.some(p => p.test(line));
        break;
      case 'lint':
        isMatch = lintPatterns.some(p => p.test(line));
        break;
      case 'type-error':
        isMatch = typeErrorPatterns.some(p => p.test(line));
        break;
      case 'flaky':
        isMatch = flakyPatterns.some(p => p.test(line));
        break;
      case 'test-failure':
        isMatch = testFailurePatterns.some(p => p.test(line));
        break;
      default:
        // unknown category - 收集前 5 條非空 line
        isMatch = line.trim().length > 0;
    }
    
    if (isMatch) {
      evidenceLines.push(extractEvidence(lineNum, line.toString(), line));
    }
  }

  // 根據類別設定 rootCause 和 suggestedFix
  let rootCause = '';
  let suggestedFix = '';
  let confidence = 0.9;

  switch (matchedCategory) {
    case 'dependency':
      rootCause = 'Missing or inaccessible dependency package';
      suggestedFix = 'Check package name, registry access, and package.json version constraints. Consider using alternative package sources or fixing network/configuration issues.';
      break;
    case 'lint':
      rootCause = 'Code style or syntax violation detected by linter';
      suggestedFix = 'Fix linting errors according to project ESLint/Prettier configuration. Run linting locally and fix highlighted issues.';
      break;
    case 'type-error':
      rootCause = 'TypeScript type checking failure';
      suggestedFix = 'Review type definitions, ensure all types are correctly imported/exported, and fix type mismatches. Run `tsc --noEmit` locally to diagnose.';
      break;
    case 'test-failure':
      // 特別處理 timezone 問題
      if (/timezone|Date.*mismatch|utc/i.test(logText) || 
          /\d{4}-\d{2}-\d{2}.*\d{4}-\d{2}-\d{2}/.test(logText)) {
        rootCause = 'Timezone-dependent test failure: test expects specific date but timezone offset causes date to differ by one day';
        suggestedFix = 'Fix timezone in tests by setting TZ=UTC before running tests, or use fixed UTC timestamps in assertions instead of local dates.';
      } else {
        rootCause = 'Test assertion failure';
        suggestedFix = 'Review failing test assertions, check test data/mocks, and ensure expected values match actual code behavior.';
      }
      break;
    case 'flaky':
      rootCause = 'Intermittent test failure, possibly due to timing or race condition';
      suggestedFix = 'Add retry logic, increase timeouts, or fix race conditions. Consider using deterministic test data and proper synchronization.';
      break;
    case 'unknown':
      rootCause = 'No clear failure pattern detected';
      suggestedFix = 'Review log for underlying issues or check for non-standard error patterns.';
      break;
  }

  return {
    category: matchedCategory,
    confidence: confidence,
    evidenceLines: evidenceLines,
    rootCause: rootCause,
    suggestedFix: suggestedFix,
  };
}