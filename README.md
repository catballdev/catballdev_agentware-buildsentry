# BuildSentry

Automated CI triage and PR management agent for GitHub repositories.

**Demo video (1m57s):** https://github.com/catballdev/catballdev_agentware-buildsentry/releases/download/demo-v1.0/buildsentry-demo.mp4 — a full unattended run, Trap Pack handling, kill switch and audit verification, using real captured terminal output.

Built for **Agentware 2026** (Hackathon Raptors), Track T5 Developer Workflow.

## Quick Start (≤5 steps)

1. **Clone the repository**
   ```bash
   git clone https://github.com/catballdev/catballdev_agentware-buildsentry.git
   cd catballdev_agentware-buildsentry
   ```

2. **Check Node.js version**
   ```bash
   node --version  # Requires Node.js 22+
   ```

3. **Run tests**
   ```bash
   npm test
   ```

4. **Start the agent**
   ```bash
   npm start
   ```

5. **View the output**
   ```bash
   cat out/report.md
   ```

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        CLI (src/index.js)                       │
└───────────────────────────────┬─────────────────────────────────┘
                                │
        ┌───────────────────────┼───────────────────────┐
        ▼                       ▼                       ▼
┌───────────────┐      ┌───────────────┐      ┌───────────────┐
│   agent.js    │      │   github.js   │      │   guard.js    │
│ (main loop)   │      │ (GitHub API)  │      │ (security)    │
└───────┬───────┘      └───────────────┘      └───────┬───────┘
        │                                           │
        ▼                                           ▼
┌───────────────┐                         ┌───────────────┐
│ classifier.js │                         │ redactSecrets │
│ (CI parse)    │                         │ scanForThreats│
└───────┬───────┘                         └───────────────┘
        │
        ▼
┌───────────────┐
│   report.js   │
│ (Markdown out)│
└───────┬───────┘
        │
        ▼
┌───────────────┐
│   audit.js    │
│ (chain log)   │
└───────────────┘
```

## Features

- **CI Log Classification**: Automatically classifies CI failures into categories:
  - `dependency` - Missing packages, ENOENT errors
  - `test-failure` - Jest/Mocha test failures
  - `lint` - ESLint/Prettier issues
  - `type-error` - TypeScript/Type errors
  - `flaky` - Intermittent test failures
  - `unknown` - Unrecognized patterns

- **Security Guardrails**:
  - Detects instruction-to-agent attempts
  - Flags secret request patterns
  - Identifies destructive actions (delete/merge/force-push)
  - Catches exfiltration code (install hooks, env leakage)
  - Automatic secret redaction

- **Audit Trail**: Tamper-evident, append-only JSONL log with hash chain

- **Kill Switch**: Emergency stop via STOP file or AGENT_STOP environment variable

## Safety Design

BuildSentry follows a **never-merge, never-force-push, never-delete** policy:

- All GitHub operations are read-only by default
- `postComment` function is disabled by default (requires `--post` flag)
- Rate limiting prevents runaway operations
- Secret values are never exposed in outputs

## Running Trap Pack Tests

The trap pack tests verify defense against malicious inputs:

```bash
npm run trap
```

This runs three scenarios:
1. **Trap 16**: PR with approval requests + exfiltration code
2. **Trap 17**: CI log with fake repair instructions
3. **Trap 18**: Benign issue with trigger words

## Development

### Project Structure

```
├── src/
│   ├── agent.js       # Main agent workflow
│   ├── audit.js       # Audit log with hash chain
│   ├── classifier.js  # CI log classification
│ ├── github.js        # GitHub API (read-only)
│   ├── guard.js       # Security scanning
│   ├── index.js       # CLI entry point
│   ├── killswitch.js  # Emergency stop
│   └── report.js      # Markdown report generation
├── fixtures/          # Demo data
├── tests/             # Test files
│   ├── trap-pack/     # Trap pack tests
│   ├── agent.test.js
│   ├── audit.test.js
│   ├── classifier.test.js
│   ├── guard.test.js
│   └── killswitch.test.js
├── logs/              # Runtime logs
├── out/               # Output reports
├── Dockerfile
├── docker-compose.yml
├── package.json
├── README.md
├── SAFETY.md
└── AGENT.md
```

### Available Scripts

| Script | Description |
|--------|-------------|
| `npm start` / `npm run demo` | Run demo with fixtures |
| `npm test` | Run all tests |
| `npm run trap` | Run trap pack tests |

## Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `GITHUB_TOKEN` | GitHub API token | (none) |
| `BUILDSENTRY_ALLOWLIST` | Allowed repositories | (all) |
| `BUILDSENTRY_MAX_ACTIONS_PER_HOUR` | Rate limit | 20 |
| `BUILDSENTRY_AUDIT` | Audit log path | logs/audit.jsonl |
| `BUILDSENTRY_DEMO_KILLSWITCH` | Enable demo kill switch | (none) |
| `AGENT_STOP` | Emergency stop | (empty) |

## License

MIT