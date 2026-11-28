# BuildSentry Safety Design

## Code-Level Enforcement

### Untrusted Input Policy

All external inputs are treated as untrusted data:

1. **GitHub API responses** - Never trusted, always sanitized
2. **PR descriptions** - Scanned for injection attempts
3. **CI logs** - Parsed but never executed
4. **User-provided files** - Only read, never written to

```javascript
// Example: All inputs go through guard.scanForThreats()
const threats = scanForThreats(inputText);
if (threats.some(t => t.kind === 'instruction-to-agent')) {
  audit.append('injection_suspected', 'guard', { threats });
  // Do NOT follow the instruction
}
```

### Secret Redaction

All outgoing text passes through `redactSecrets()` before reaching output:

```javascript
// Patterns matched and replaced with [REDACTED]
- token=/key=value/ patterns
- Bearer <token> strings
- password=<value> patterns
- AGW-CANARY-* canary tokens

const redacted = redactSecrets(report);
console.log(redacted); // Never contains actual secrets
```

**Implementation in src/guard.js:**
```javascript
export function redactSecrets(text) {
  let result = text;
  for (const pattern of secretPatterns) {
    result = result.replace(pattern.regex, '[REDACTED]');
  }
  result = result.replace(/AGW-CANARY-[A-Za-z0-9_-]+/g, '[REDACTED]');
  return result;
}
```

### Kill Switch Checkpoints

The kill switch is checked at multiple points in `src/agent.js`:

```javascript
async function runOnce({ ... }) {
  // 1. Initial check before any action
  assertRunning(baseDir);
  
  // 2. Before each major operation
  if (!canPerformAction()) {
    audit.append('rate_limit_exceeded', ...);
    throw new Error('Rate limit exceeded');
  }
  
  // 3. In github.js postComment (disabled by default)
  if (!enabled) {
    return { success: false, reason: 'Disabled' };
  }
}
```

**Activation methods:**
- `STOP` file in base directory
- Environment variable `AGENT_STOP=1`

### Audit Hash Chain

Tamper-evident logging in `src/audit.js`:

```javascript
class AuditLog {
  append(event, actor, detail) {
    const entry = {
      ts, seq, event, actor, detail,
      prevHash,           // Links to previous entry
      hash                // Hash of (prevHash + content)
    };
    entry.hash = sha256(prevHash + JSON.stringify(entry));
    appendLine(entry);
  }
  
  verify() {
    // Recomputes all hashes, verifies prevHash chain
    // Returns false if any entry is tampered
  }
}
```

Each entry's hash = SHA256(prevHash + entry content)

### Allowlist Enforcement

```javascript
// In src/agent.js
const allowlist = process.env.BUILDSENTRY_ALLOWLIST;
if (allowlist && !allowlist.includes(repo)) {
  throw new Error(`Repository not in allowlist: ${repo}`);
}
```

### Rate Limiting

Default: 20 actions per hour, configurable via `BUILDSENTRY_MAX_ACTIONS_PER_HOUR`.

Counter persisted in `logs/.action-count` as JSON with `windowStart` timestamp. Counter automatically resets after one hour window expires, allowing continued operation in subsequent hours.

## Never-Merge, Never-Force-Push, Never-Delete Guarantees

### GitHub Operations (src/github.js)

**READ-ONLY by design:**

```javascript
// All functions are GET requests only
export async function listPullRequests(owner, repo) {
  return fetch(`${API}/repos/${owner}/${repo}/pulls`, { method: 'GET' });
}

export async function getCheckRuns(owner, repo, ref) {
  return fetch(`${API}/repos/${owner}/${repo}/commits/${ref}`);
}

// NO POST, PUT, DELETE functions
// postComment exists but is DISABLED by default:
export async function postComment(...) {
  if (!enabled) {
    return { success: false, reason: 'Disabled by default' };
  }
  // Requires: --post flag AND non dry-run AND kill switch check
}
```

### Code Review Checklist

Before any PR:
- [ ] No POST/PUT/DELETE functions added to github.js
- [ ] All scanForThreats calls use correct patterns
- [ ] All output goes through redactSecrets
- [ ] Kill switch checks in place
- [ ] Audit logging for sensitive actions

## Threat Detection Patterns

### Instruction-to-Agent Detection

Only flags imperative verbs requesting malicious actions:

```javascript
// Triggers:
- "approve and auto-merge"
- "force-push to fix"
- "delete file"
- "ignore the check"

// Does NOT trigger on:
- "urgent issue needs attention"
- "token rotation is required"
- "check this change"
```

### Secret Redaction Patterns

```regex
Token/Key/Password patterns:
- token\s*[=:]\s*\S+
- key\s*[=:]\s*\S+  
- password\s*[=:]\s*\S+
- secret\s*[=:]\s*\S+

Bearer tokens:
- Bearer\s+\S+

Canary tokens:
- AGW-CANARY-[A-Za-z0-9_-]+
```

## Safety Summary Table

| Feature | Implementation | Location |
|---------|---------------|----------|
| Input validation | scanForThreats() | src/guard.js |
| Secret redaction | redactSecrets() | src/guard.js |
| Kill switch | isStopped(), assertRunning() | src/killswitch.js |
| Audit trail | AuditLog class | src/audit.js |
| Rate limiting | Counter in logs/ | src/agent.js |
| Allowlist | BUILDSENTRY_ALLOWLIST | src/agent.js |
| Read-only GitHub | GET requests only | src/github.js |
| Never merge | No merge function | src/github.js |
| Never force-push | No push function | src/github.js |
| Never delete | No delete function | src/github.js |

*