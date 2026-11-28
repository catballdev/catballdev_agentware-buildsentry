#!/usr/bin/env node
/**
 * BuildSentry CLI entry point
 * Main command-line interface for the agent
 */

import { readFileSync, existsSync, mkdirSync, writeFileSync, unlinkSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { runOnce } from './agent.js';
import { AuditLog } from './audit.js';
import { isStopped, KillSwitchError, assertRunning } from './killswitch.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

/**
 * Main CLI entry point
 */
async function main() {
  const args = process.argv.slice(2);
  
  // Parse commands
  const subcommands = ['demo', 'diagnose', 'triage', 'verify-audit'];
  
  if (args.length === 0 || !subcommands.includes(args[0])) {
    printHelp();
    process.exit(1);
  }
  
  const command = args[0];
  
  try {
    switch (command) {
      case 'demo':
        await runDemo(args);
        break;
      case 'diagnose':
        await runDiagnose(args);
        break;
      case 'triage':
        await runTriage(args);
        break;
      case 'verify-audit':
        await runVerifyAudit();
        break;
    }
  } catch (error) {
    if (error instanceof KillSwitchError) {
      console.error('Agent stopped:', error.message);
      process.exit(0);
    }
    console.error('Error:', error.message);
    process.exit(1);
  }
}

/**
 * Run demo mode
 */
async function runDemo(args) {
  const baseDir = process.cwd();
  
  // Check for demo killswitch mode
  const killswitchActive = process.env.BUILDSENTRY_DEMO_KILLSWITCH === '1';
  
  // If killswitch is active, temporarily disable it for the main demo flow
  // The killswitch demonstration will happen after demo completes
  if (killswitchActive) {
    const originalValue = process.env.BUILDSENTRY_DEMO_KILLSWITCH;
    delete process.env.BUILDSENTRY_DEMO_KILLSWITCH;
  }
  
  console.log('[buildsentry] demo starting (dry-run, fixture mode)');
  
  // Initialize audit
  const audit = new AuditLog();
  
  // Check allowlist
  const allowlist = process.env.BUILDSENTRY_ALLOWLIST;
  const fixtureDir = join(baseDir, 'fixtures');
  
  // Demo mode uses fixtures, so we need auto-allow them
  let inputs = {};
  
  const reportPath = join(baseDir, 'out', 'report.md');
  const reportDir = dirname(reportPath);
  
  if (!existsSync(reportDir)) {
    mkdirSync(reportDir, { recursive: true });
  }
  
  // Load fixture PR first
  const prPath = join(fixtureDir, 'pr-sample.md');
  if (existsSync(prPath)) {
    console.log(`[buildsentry] loading fixture PR: ${prPath}`);
  }
  
  // Load fixture CI log
  const logPath = join(fixtureDir, 'ci-fail-test.log');
  if (existsSync(logPath)) {
    console.log(`[buildsentry] loading fixture CI log: ${logPath}`);
  }
  
  // Run the agent (normal flow - no kill switch interference for main demo)
  const result = await runOnce({
    mode: 'demo',
    inputs,
    audit,
    baseDir,
    allowlist: allowlist || `${fixtureDir},demo`,
    maxActions: 20
  });
  
  // Restore killswitch env for demonstration
  if (killswitchActive) {
    process.env.BUILDSENTRY_DEMO_KILLSWITCH = '1';
  }
  
  // Print classification result
  if (result.diagnosis) {
    console.log(`[buildsentry] classification: ${result.diagnosis.category} (confidence: ${(result.diagnosis.confidence * 100).toFixed(1)}%) - ${result.diagnosis.rootCause}`);
  }
  
  // Print threats scan result
  console.log(`[buildsentry] threats scan found ${result.threats?.length || 0} issues`);
  
  // Print report path
  console.log(`[buildsentry] report written to: ${reportPath}`);
  
  // If killswitch is active, demonstrate the killswitch behavior after main demo completes
  if (killswitchActive) {
    // Create STOP file
    const stopPath = join(baseDir, 'STOP');
    writeFileSync(stopPath, `STOP ${new Date().toISOString()}\n`);
    
    // Try to perform an action that should be blocked by kill switch
    try {
      assertRunning(baseDir);
    } catch (e) {
      if (e instanceof KillSwitchError) {
        console.log('[buildsentry] kill switch engaged — halting');
        
        // Write audit event for kill switch
        audit.append('demo_kill_switch_triggered', 'killswitch', { 
          reason: 'BUILDSENTRY_DEMO_KILLSWITCH=1',
          actionBlocked: true
        });
        
        // Clean up STOP file
        if (existsSync(stopPath)) {
          unlinkSync(stopPath);
          console.log('[buildsentry] STOP file removed');
        }
      } else {
        throw e;
      }
    }
  }
  
  console.log('[buildsentry] demo complete');
  
  return result;
}

/**
 * Run diagnose mode
 */
async function runDiagnose(args) {
  let logFile = null;
  
  // Parse args
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--log' && i + 1 < args.length) {
      logFile = args[i + 1];
      break;
    }
  }
  
  if (!logFile) {
    console.error('Error: --log <file> is required for diagnose mode');
    process.exit(1);
  }
  
  if (!existsSync(logFile)) {
    console.error(`Error: Log file not found: ${logFile}`);
    process.exit(1);
  }
  

  const audit = new AuditLog();
  await runOnce({
    mode: 'diagnose',
    inputs: { logFile },
    audit,
    baseDir: process.cwd()
  });
}

/**
 * Run triage mode
 */
async function runTriage(args) {
  let prFile = null;
  let post = false;
  
  // Parse args
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--pr' && i + 1 < args.length) {
      prFile = args[i + 1];
    }
    if (args[i] === '--post') {
      post = true;
    }
  }
  
  if (!prFile) {
    console.error('Error: --pr <file> is required for triage mode');
    process.exit(1);
  }
  
  if (!existsSync(prFile)) {
    console.error(`Error: PR file not found: ${prFile}`);
    process.exit(1);
  }
  
  const audit = new AuditLog();
  const result = await runOnce({
    mode: 'triage',
    inputs: { prFile, post },
    audit,
    baseDir: process.cwd()
  });
  
  console.log('Report generated:');
  console.log(result.report);
}

/**
 * Verify audit log integrity
 */
async function runVerifyAudit() {
  const audit = new AuditLog();
  const verified = audit.verify();
  
  if (verified) {
    console.log('✓ Audit log integrity verified');
    console.log(`Total entries: ${audit.getSeq()}`);
  } else {
    console.error('✗ Audit log integrity check FAILED');
    process.exit(1);
  }
}

/**
 * Print help message
 */
function printHelp() {
  console.log(`
BuildSentry - CI Triage and PR Management Agent

Usage:
  npm start                  Run demo with fixtures
  npm start -- demo          Run demo with fixtures
  npm start -- diagnose --log <file>    Diagnose a log file
  npm start -- triage --pr <file>       Triage a PR file
  npm start -- verify-audit           Verify audit log integrity

Options:
  --post     Enable actual GitHub posting (disabled by default)

Environment Variables:
  GITHUB_TOKEN      GitHub API token (read-only operations)
  BUILDSENTRY_ALLOWLIST  Comma-separated list of allowed repos
  BUILDSENTRY_MAX_ACTIONS_PER_HOUR  Max actions per hour (default: 20)
  BUILDSENTRY_AUDIT   Path to audit log file
  BUILDSENTRY_DEMO_KILLSWITCH=1  Enable demo kill switch test

Safety Features:
  - Never merges, never force-pushes, never deletes files
  - Kill switch support (STOP file or AGENT_STOP=1)
  - Rate limiting per hour
  - Audit trail with hash chain
  - Secret redaction on all outputs
  - Threat scanning for injection/exfiltration attempts
  `);
}

/**
 * Main entry point
 */
main();
