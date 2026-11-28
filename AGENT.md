# BuildSentry Agent Specification

## Model and Stack

| Component | Version/Tech |
|-----------|--------------|
| Runtime | Node.js 22 (ESM) |
| Dependencies | **ZERO external dependencies** - uses only Node.js built-in modules |
| Core Engine | Rule-based classification (no LLM required) |

## Architecture Decision

**Determinism over LLM:** BuildSentry uses deterministic rule-based pattern matching instead of relying on LLM inference. This ensures:

- Predictable output across runs
- No API cost for basic triage
- Works in air-gapped environments
- Zero privacy concerns with CI logs

### LLM Integration (Optional, Disabled by Default)

LLM enhancement can be enabled via environment variable:

```bash
LLM_API_KEY=<your-key> npm start
```

**Stub implementation in `src/llm.js` (not yet implemented):**

```javascript
/**
 * LLM integration stub
 * To be implemented when LLM_API_KEY is set
 */
export async function enhanceDiagnosis(classification) {
  // Future: Call external API with classification
  // Return enhanced root cause and fix suggestions
  return classification;
}
```

## Processing Pipeline

```
Input (PR/Log)
      │
      ▼
┌─────────────────┐
│  guard.js       │ ◄── Scan for threats, redact secrets
│ - scanForThreats│
│ - redactSecrets │
└─────────────────┘
      │
      ▼
┌─────────────────┐
│ classifier.js   │ ◄── Classify CI failures
│ - categorize    │
│ - find evidence │
│ - suggest fix   │
└─────────────────┘
      │
      ▼
┌─────────────────┐
│ report.js       │ ◄── Generate Markdown report
│ - renderTriage  │
│ - format output │
└─────────────────┘
      │
      ▼
Output (report.md)
```

## Data Flow Rules

### Rule 1: Input as Untrusted Data

All input is treated as potentially malicious:

```javascript
// Never trust
const threats = scanForThreats(pullRequest.description);
const classification = classifyLog(ciLog);
```

### Rule 2: Output Sanitization

All output passes through redaction:

```javascript
const report = renderTriageReport({ ... });
const safeReport = redactSecrets(report);
writeFileSync('out/report.md', safeReport);
```

### Rule 3: Kill Switch Checks

Every major action checks:

```javascript
assertRunning(baseDir); // Throws KillSwitchError if stopped
```

## State Persistence

No external database required. State is:

- **Audit log:** `logs/audit.jsonl` (JSONL with hash chain)
- **Action counter:** `logs/.action-count` (plain text)
- **Reports:** `out/report.md` (Markdown)

## Exit Strategies

BuildSentry gracefully handles termination:

1. **Kill switch** → Clean exit, audit logged
2. **Rate limit** → Stop processing, log reason
3. **Exception** → Log error, preserve audit trail

## Extensibility

The agent is designed for extension:

- `src/llm.js` - Future LLM integration point
- `src/plugins/` - Plugin directory (future)
- `process.env` - All config via environment

*