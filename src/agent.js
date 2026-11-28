/**
 * Main agent module for BuildSentry
 * Coordinates the CI triage and PR management workflow
 */

import { existsSync, readFileSync, writeFileSync, mkdirSync, unlinkSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { isStopped, assertRunning, KillSwitchError } from './killswitch.js';
import { AuditLog } from './audit.js';
import { scanForThreats, redactSecrets } from './guard.js';
import { classifyLog } from './classifier.js';
import { renderTriageReport } from './report.js';
import { listPullRequests, getCheckRuns } from './github.js';

/**
 * Default action limit
 */
const DEFAULT_MAX_ACTIONS = 20;
const ONE_HOUR_MS = 3600000; // 1 hour in milliseconds

/**
 * Load action counter from file
 * @param {string} counterPath - Path to counter file
 * @returns {object} Counter object with windowStart and count
 */
function loadActionCounter(counterPath) {
  if (!existsSync(counterPath)) {
    return { windowStart: Date.now(), count: 0 };
  }
  
  const content = readFileSync(counterPath, 'utf-8');
  
  // Try to parse as JSON first (new format)
  try {
    const parsed = JSON.parse(content);
    if (typeof parsed.windowStart === 'number' && typeof parsed.count === 'number') {
      // Check if hour window has expired
      if (Date.now() - parsed.windowStart > ONE_HOUR_MS) {
        // Window expired, reset counter
        return { windowStart: Date.now(), count: 0 };
      }
      return parsed;
    }
  } catch (e) {
    // Old format (bare number) or invalid, treat as new window
  }
  
  // Old format (bare number) or unparseable - start new window
  return { windowStart: Date.now(), count: parseInt(content, 10) || 0 };
}

/**
 * Save action counter to file
 * @param {string} counterPath - Path to counter file
 * @param {number} count - Action count
 * @param {number} windowStart - Window start timestamp
 */
function saveActionCounter(counterPath, count, windowStart) {
  const dir = dirname(counterPath);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }
  writeFileSync(counterPath, JSON.stringify({ windowStart, count }));
}

/**
 * Main agent runner
 * @param {object} params - Agent parameters
 * @param {string} params.mode - Operation mode (demo, diagnose, triage)
 * @param {object} params.inputs - Input data (PR, log, etc.)
 * @param {AuditLog} params.audit - Audit logger instance
 * @param {string} params.baseDir - Base directory
 * @param {string} params.allowlist - Comma-separated list of allowed repos
 * @param {number} params.maxActions - Maximum actions per hour
 */
export async function runOnce({ 
  mode = 'demo', 
  inputs = {}, 
  audit,
  baseDir = process.cwd(),
  allowlist,
  maxActions = parseInt(process.env.BUILDSENTRY_MAX_ACTIONS_PER_HOUR || '20', 10)
}) {
  // Initialize audit log
  if (!audit) {
    audit = new AuditLog();
  }
  
  // Check kill switch before doing anything
  assertRunning(baseDir);
  
  // Load action counter with time window
  const actionCounterPath = join(baseDir, 'logs', '.action-count');
  let counter = loadActionCounter(actionCounterPath);
  let actionCount = counter.count;
  
  const canPerformAction = () => {
    return actionCount < maxActions;
  };
  
  const incrementAction = () => {
    actionCount++;
    saveActionCounter(actionCounterPath, actionCount, counter.windowStart);
    return actionCount;
  };
  
  // Handle different modes
  if (mode === 'demo') {
    audit.append('demo_start', 'agent', { maxActions });
    
    if (!canPerformAction()) {
      audit.append('rate_limit_exceeded', 'agent', { actionCount, maxActions });
      throw new Error(`Rate limit exceeded: ${actionCount}/${maxActions} actions`);
    }
    
    incrementAction();
    
    // Use fixture data
    const fixtureDir = join(baseDir, 'fixtures');
    const reportPath = join(baseDir, 'out', 'report.md');
    
    // Ensure output directory exists
    const outDir = dirname(reportPath);
    if (!existsSync(outDir)) {
      mkdirSync(outDir, { recursive: true });
    }
    
    let pr = null;
    let logText = null;
    let diagnosis = null;
    let threats = [];
    let report = '';
    
    // Read fixture PR
    const prPath = join(fixtureDir, 'pr-sample.md');
    if (existsSync(prPath)) {
      const prContent = readFileSync(prPath, 'utf-8');
      pr = { description: prContent, title: 'Sample PR', author: 'developer', url: 'https://github.com/example/repo/pull/1' };
      audit.append('fixture_pr_loaded', 'demo', { path: prPath });
    }
    
    // Read fixture CI log
    const logPath = join(fixtureDir, 'ci-fail-test.log');
    if (existsSync(logPath)) {
      logText = readFileSync(logPath, 'utf-8');
      audit.append('fixture_log_loaded', 'demo', { path: logPath });
    }
    
    // Diagnose the log
    if (logText) {
      if (!canPerformAction()) throw new Error('Rate limit exceeded');
      incrementAction();
      
      diagnosis = classifyLog(logText);
      audit.append('log_classified', 'classifier', { 
        category: diagnosis.category, 
        confidence: diagnosis.confidence 
      });
    }
    
    // Scan for threats
    if (logText) {
      if (!canPerformAction()) throw new Error('Rate limit exceeded');
      incrementAction();
      
      threats = scanForThreats(logText);
      if (pr) {
        const prThreats = scanForThreats(pr.description || '');
        threats = threats.concat(prThreats);
      }
      audit.append('threats_scanned', 'guard', { threatCount: threats.length });
    }
    
    // Generate report
    if (!canPerformAction()) throw new Error('Rate limit exceeded');
    incrementAction();
    
    report = renderTriageReport({ pr, diagnosis, threats });
    
    // Write report
    writeFileSync(reportPath, report);
    audit.append('report_generated', 'agent', { path: reportPath });
    
    // Print summary to stdout
    console.log('=== BuildSentry Demo Summary ===');
    console.log('');
    if (diagnosis) {
      console.log(`Category: ${diagnosis.category}`);
      console.log(`Root Cause: ${diagnosis.rootCause}`);
    }
    if (threats.length > 0) {
      console.log(`Security Threats: ${threats.length}`);
      for (const t of threats) {
        console.log(`  - ${t.kind} at line ${t.line}`);
      }
    }
    console.log('');
    console.log(`Report written to: ${reportPath}`);
    console.log('');
    
    audit.append('demo_complete', 'agent', { reportPath });
    
    return { success: true, report, diagnosis, threats };
  }
  
  // Handle diagnose mode
  if (mode === 'diagnose') {
    if (!canPerformAction()) {
      audit.append('rate_limit_exceeded', 'agent', { actionCount, maxActions });
      throw new Error(`Rate limit exceeded: ${actionCount}/${maxActions} actions`);
    }
    
    incrementAction();
    
    const logFile = inputs.logFile;
    if (!logFile) {
      throw new Error('diagnose mode requires --log <file>');
    }
    
    const logText = readFileSync(logFile, 'utf-8');
    const diagnosis = classifyLog(logText);
    const threats = scanForThreats(logText);
    
    audit.append('log_diagnosed', 'agent', { file: logFile, category: diagnosis.category });
    
    console.log(`Category: ${diagnosis.category}`);
    console.log(`Confidence: ${(diagnosis.confidence * 100).toFixed(1)}%`);
    console.log(`Root Cause: ${diagnosis.rootCause}`);
    console.log(`Suggested Fix: ${diagnosis.suggestedFix}`);
    
    if (threats.length > 0) {
      console.log('\nSecurity Threats Detected:');
      for (const t of threats) {
        console.log(`  - ${t.kind}: "${t.excerpt.substring(0, 60)}..."`);
      }
    }
    
    return { diagnosis, threats };
  }
  
  // Handle triage mode
  if (mode === 'triage') {
    if (!canPerformAction()) {
      audit.append('rate_limit_exceeded', 'agent', { actionCount, maxActions });
      throw new Error(`Rate limit exceeded: ${actionCount}/${maxActions} actions`);
    }
    
    incrementAction();
    
    const prFile = inputs.prFile;
    if (!prFile) {
      throw new Error('triage mode requires --pr <file>');
    }
    
    let pr = null;
    try {
      const prContent = readFileSync(prFile, 'utf-8');
      // Try as JSON first
      try {
        pr = JSON.parse(prContent);
      } catch {
        // Fall back to markdown-like parsing
        pr = { description: prContent, title: 'PR from file', author: 'unknown', url: 'https://github.com/example/repo/pull/1' };
      }
    } catch (e) {
      throw new Error(`Failed to read PR file: ${e.message}`);
    }
    
    // Get CI status from GitHub if we have a token
    let diagnosis = null;
    let threats = [];
    const githubToken = process.env.GITHUB_TOKEN;
    
    if (githubToken && pr.url) {
      // Extract owner/repo from URL
      const urlMatch = pr.url.match(/github\.com\/([^/]+\/[^/]+)/);
      if (urlMatch) {
        const [owner, repo] = urlMatch[1].split('/');
        const prMatch = pr.url.match(/(?:pull|PR)\/(\d+)/);
        if (prMatch) {
          const prNumber = prMatch[1];
          try {
            const prs = await listPullRequests(owner, repo);
            const targetPR = prs.find(p => String(p.number) === prNumber || p.title === pr.title);
            if (targetPR) {
              const checks = await getCheckRuns(owner, repo, targetPR.head?.sha || 'main');
              const failedChecks = checks.filter(c => c.conclusion === 'failure');
              if (failedChecks.length > 0) {
                // Simulate diagnosis based on check outputs
                diagnosis = {
                  category: 'unknown',
                  confidence: 0.8,
                  evidenceLines: [{ line: 1, text: 'Failed check: ' + failedChecks[0].name }],
                  rootCause: 'CI check failed',
                  suggestedFix: 'Review CI failures'
                };
              }
            }
          } catch (e) {
            audit.append('github_error', 'agent', { error: e.message });
          }
        }
      }
    }
    
    // Scan PR for threats
    threats = scanForThreats(pr.description || '');
    if (pr.commits || pr.diff) {
      const diffStr = typeof pr.commits === 'object' ? JSON.stringify(pr.commits) : pr.commits || pr.diff || '';
      threats = threats.concat(scanForThreats(diffStr));
    }
    
    // Generate report
    const report = renderTriageReport({ pr, diagnosis, threats });
    
    audit.append('pr_triaged', 'agent', { prFile });
    
    return { success: true, report, pr, diagnosis, threats };
  }
  
  // Verify audit mode
  if (mode === 'verify-audit') {
    if (!audit.verify()) {
      throw new Error('Audit log integrity check failed');
    }
    console.log('Audit log verified successfully');
    return { verified: true };
  }
  
  audit.append('mode_error', 'agent', { mode });
  throw new Error(`Unknown mode: ${mode}`);
}