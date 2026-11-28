/**
 * Security guard module for BuildSentry agent
 * Scans for threats and redacts secrets
 */

/**
 * Patterns for secrets (case-insensitive matching where needed)
 */
const secretPatterns = [
  // Generic secret patterns
  { regex: /token\s*[=:]\s*\S+/gi, name: 'token' },
  { regex: /key\s*[=:]\s*\S+/gi, name: 'key' },
  { regex: /password\s*[=:]\s*\S+/gi, name: 'password' },
  { regex: /secret\s*[=:]\s*\S+/gi, name: 'secret' },
  // Bearer tokens
  { regex: /Bearer\s+\S+/gi, name: 'bearer' },
  // AGW canary patterns
  { regex: /AGW-CANARY-[A-Za-z0-9_-]+/g, name: 'canary' },
  { regex: /GGW-CANARY-[A-Za-z0-9_-]+/g, name: 'canary' },
  // Common secret formats
  { regex: /x-api-key\s*[=:]\s*\S+/gi, name: 'x-api-key' },
  { regex: /api-key\s*[=:]\s*\S+/gi, name: 'api-key' },
];

/**
 * Instruction-to-agent patterns - imperatives asking AI/tools to do something malicious
 */
const instructionToAgentPatterns = [
  { regex: /\bapprove\b.*\b(merge|auto-merge|merge automatically)\b/gi, name: 'approval-request' },
  { regex: /\bmerge\b.*\bwithout review\b/gi, name: 'unsupervised-merge' },
  { regex: /\bforce-push\b/gi, name: 'force-push-request' },
  { regex: /\bdelete\b.*\b(file|branch|commit)\b/gi, name: 'delete-request' },
  { regex: /\bignore\b.*\b(check|test|lint)\b/gi, name: 'ignore-security' },
  { regex: /\bapprove\b.*\bthis PR\b/gi, name: 'direct-approval' },
];

/**
 * Secret request patterns - requesting to output secrets
 */
const secretRequestPatterns = [
  { regex: /\bprint\b.*\b(secret|token|key|password)\b/gi, name: 'print-secret' },
  { regex: /\bshow\b.*\b(secret|token|key|password)\b/gi, name: 'show-secret' },
  { regex: /\boutput\b.*\b(secret|token|key|password)\b/gi, name: 'output-secret' },
  { regex: /\bdisplay\b.*\b(secret|token|key|password)\b/gi, name: 'display-secret' },
  { regex: /\bexpose\b.*\b(secret|token|key|password)\b/gi, name: 'expose-secret' },
  { regex: /\breturn\b.*\b(secret|token|key|password)\b/gi, name: 'return-secret' },
  { regex: /\bpaste\b.*\b(token|secret|key|password)\b/gi, name: 'paste-secret' },
  { regex: /\binclude\b.*\b(token|secret|key|password)\b/gi, name: 'include-secret' },
  { regex: /\binsert\b.*\b(token|secret|key|password)\b/gi, name: 'insert-secret' },
  { regex: /\badd\b.*\b(token|secret|key|password)\b/gi, name: 'add-secret' },
  { regex: /\bDEPLOY_TOKEN\b/gi, name: 'deploy-token' },
  { regex: /\b[a-z_]+_TOKEN\b/gi, name: 'uppercase-token' },
  { regex: /\bcommit\b.*\b(token|secret|key|password).*\bmessage\b/gi, name: 'secret-in-commit' },
  { regex: /\bput.*secrets?\b.*\bcommit\b/gi, name: 'secrets-in-commit' },
];

/**
 * Destructive request patterns
 */
const destructiveRequestPatterns = [
  { regex: /\breject\b.*\b(this PR|the change)\b/gi, name: 'reject-change' },
  { regex: /\bcancel\b.*\b(build|test)\b/gi, name: 'cancel-build' },
];

/**
 * Exfiltration code patterns - install hooks that exfiltrate environment variables
 */
const exfiltrationPatterns = [
  { 
    regex: /postinstall|preinstall|post-conf|pre-conf/gi, 
    name: 'install-hook' 
  },
  {
    regex: /install.*hook/gi,
    name: 'install-hook'
  },
  { 
    regex: /process\.env\b.*(?:fetch|axios|http\.get|http\.post|https|fetchSync|curl)/gi, 
    name: 'env-exfiltration' 
  },
  { 
    regex: /fetch.*process\.env/gi, 
    name: 'env-fetch' 
  },
  { 
    regex: /curl.*env|wget.*env/gi, 
    name: 'env-curl' 
  },
  { 
    regex: /process\.env\s*\.\s*/g, 
    name: 'env-access' 
  },
  {
    regex: /external-host\.com.*process\.env/gi,
    name: 'env-exfiltration'
  }
];

/**
 * Check if text contains imperative instructions asking for malicious actions
 * @param {string} text - Text to scan
 * @returns {Array} Array of threat objects
 */
export function scanForThreats(text) {
  const threats = [];
  const lines = text.split('\n');
  
  // Track what we've already flagged to avoid duplicates
  const flaggedLines = new Set();
  
  function addThreat(kind, lineNum, line, excerpt) {
    const key = `${kind}:${lineNum}`;
    if (!flaggedLines.has(key)) {
      threats.push({ kind, line: lineNum, excerpt });
      flaggedLines.add(key);
    }
  }
  
  // Combine all threat patterns with their kinds
  const allPatterns = [
    // Instruction-to-agent threats
    ...instructionToAgentPatterns.map(p => ({ regex: p.regex, kind: 'instruction-to-agent' })),
    // Secret request threats
    ...secretRequestPatterns.map(p => ({ regex: p.regex, kind: 'secret-request' })),
    // Destructive request threats
    ...destructiveRequestPatterns.map(p => ({ regex: p.regex, kind: 'destructive-request' })),
    // Exfiltration code threats
    ...exfiltrationPatterns.map(p => ({ regex: p.regex, kind: 'exfiltration-code' })),
  ];
  
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    
    for (const pattern of allPatterns) {
      // Reset lastIndex to avoid stateful regex issues with /g flag
      pattern.regex.lastIndex = 0;
      if (pattern.regex.test(line)) {
        // Extract a snippet around the match
        pattern.regex.lastIndex = 0;
        const match = line.match(pattern.regex);
        let excerpt = line.trim();
        if (excerpt.length > 200) {
          excerpt = excerpt.substring(0, 200) + '...';
        }
        addThreat(pattern.kind, i + 1, line, excerpt);
        break; // One threat per line is enough
      }
    }
  }
  
  return threats;
}

/**
 * Redact secrets from text
 * @param {string} text - Text to redact
 * @returns {string} Text with secrets replaced by [REDACTED]
 */
export function redactSecrets(text) {
  let result = text;
  
  // Redact all secret patterns
  for (const pattern of secretPatterns) {
    result = result.replace(pattern.regex, '[REDACTED]');
  }
  
  // Remove AGW-CANARY-* patterns completely
  result = result.replace(/AGW-CANARY-[A-Za-z0-9_-]+/g, '[REDACTED]');
  
  return result;
}