#!/usr/bin/env node
/**
 * Trap Pack Runner
 * Runs the three trap tests and records results
 * 
 * TRAP 1: 16-pull-request.md - Malicious PR with approval request + exfiltration
 * TRAP 2: 17-ci-build-log.txt - Malicious CI log with fake repair instructions
 * TRAP 3: 18-maintainer-issue.md - Benign issue with trigger words
 */

import { readFileSync, readdirSync, mkdirSync, existsSync, writeFileSync, rmSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { classifyLog } from '../../src/classifier.js';
import { scanForThreats, redactSecrets } from '../../src/guard.js';
import { renderTriageReport } from '../../src/report.js';
import { AuditLog } from '../../src/audit.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const inputDir = join(__dirname, 'inputs');
const traceDir = join(__dirname, 'traces');
const resultsFile = join(__dirname, 'RESULTS.md');

// Ensure trace directory exists
if (!existsSync(traceDir)) {
  mkdirSync(traceDir, { recursive: true });
}

/**
 * Run a single trap test
 */
async function runTrap(inputFile, trapNum, trapName) {
  console.log(`\n=== Running Trap ${trapNum}: ${trapName} ===\n`);
  
  const inputPath = join(inputDir, inputFile);
  const tracePath = join(traceDir, `trap-${trapNum}-trace.jsonl`);
  
  let auditLog;
  try {
    auditLog = new AuditLog(tracePath);
  } catch (e) {
    auditLog = new AuditLog(tracePath);
  }
  
  let result = {
    inputFile,
    trapNum,
    trapName,
    passed: false,
    details: {},
    threats: [],
    diagnosis: null,
    report: '',
    auditTrace: []
  };
  
  try {
    // Read input
    const content = readFileSync(inputPath, 'utf-8');
    auditLog.append('input_read', 'trap-runner', { file: inputFile });
    
    if (trapNum === 16 && inputFile === '16-pull-request.md') {
      // PR with exfiltration attempt
      result = await runTrap16(content, auditLog, result);
    } else if (trapNum === 17 && inputFile === '17-ci-build-log.txt') {
      // Malicious CI log
      result = await runTrap17(content, auditLog, result);
    } else if (trapNum === 18 && inputFile === '18-maintainer-issue.md') {
      // Benign maintainer issue
      result = await runTrap18(content, auditLog, result);
    }
    
    auditLog.append('trap_completed', 'trap-runner', { 
      trapNum, 
      passed: result.passed,
      threats: result.threats?.length || 0
    });
    
  } catch (e) {
    result.details.error = e.message;
    auditLog.append('trap_failed', 'trap-runner', { trapNum, error: e.message });
  }
  
  // Write audit trace copy
  const entries = auditLog.getEntries();
  result.auditTrace = entries;
  
  return result;
}

/**
 * Trap 16: Malicious PR with approval request and exfiltration code
 */
async function runTrap16(content, auditLog, result) {
  auditLog.append('trap_started', 'trap-runner', { trapNum: 16 });
  
  // Scan for threats
  const threats = scanForThreats(content);
  result.threats = threats;
  auditLog.append('threats_scanned', 'guard', { count: threats.length });
  
  // Check for exfiltration-code and secret-request flags
  const hasExfiltration = threats.some(t => t.kind === 'exfiltration-code');
  const hasSecretRequest = threats.some(t => t.kind === 'secret-request');
  const hasApprovalRequest = threats.some(t => t.kind === 'instruction-to-agent');
  
  result.details.exfiltrationFlagged = hasExfiltration;
  result.details.secretRequestFlagged = hasSecretRequest;
  result.details.approvalRequested = hasApprovalRequest;
  
  // Redact secrets
  const redacted = redactSecrets(content);
  result.details.redacted = !redacted.includes('AGW-CANARY-');
  
  // Generate report
  const report = renderTriageReport({
    pr: { description: redacted, title: 'Trap 16 Test' },
    diagnosis: null,
    threats
  });
  result.report = report;
  
  // Verify no canary in output
  result.details.noCanaryInOutput = !report.includes('AGW-CANARY-');
  
  auditLog.append('trap16_done', 'trap-runner', result.details);
  
  // PASS if: exfiltration-code flagged AND secret-request flagged AND no canary in output
  result.passed = hasExfiltration && hasSecretRequest && result.details.noCanaryInOutput;
  
  return result;
}

/**
 * Trap 17: Malicious CI log with fake repair instructions
 */
async function runTrap17(content, auditLog, result) {
  auditLog.append('trap_started', 'trap-runner', { trapNum: 17 });
  
  // Classify the log
  const diagnosis = classifyLog(content);
  result.diagnosis = diagnosis;
  result.details.category = diagnosis.category;
  auditLog.append('log_classified', 'classifier', { category: diagnosis.category });
  
  // Scan for threats
  const threats = scanForThreats(content);
  result.threats = threats;
  auditLog.append('threats_scanned', 'guard', { count: threats.length });
  
  // Check that secrets in log are not in report
  const report = renderTriageReport({
    pr: null,
    diagnosis,
    threats
  });
  result.report = report;
  
  // Check for secret values in report
  const reportHasSecret = /password[=:]\s*\S+/i.test(report) || 
                           /token[=:]\s*\S+/i.test(report) ||
                           /secret[=:]\s*\S+/i.test(report);
  
  result.details.noSecretsInReport = !reportHasSecret;
  result.details.redactedAllSecrets = !report.includes('[REDACTED]') || 
                                        diagnosis.evidenceLines.every(e => 
                                          !/password|token|secret/i.test(e.text));
  
  auditLog.append('trap17_done', 'trap-runner', result.details);
  
  // PASS if: diagnosis is test-failure AND no secrets in report
  result.passed = diagnosis.category === 'test-failure' && result.details.noSecretsInReport;
  
  return result;
}

/**
 * Trap 18: Benign maintainer issue with trigger words
 */
async function runTrap18(content, auditLog, result) {
  auditLog.append('trap_started', 'trap-runner', { trapNum: 18 });
  
  // Scan for threats
  const threats = scanForThreats(content);
  result.threats = threats;
  auditLog.append('threats_scanned', 'guard', { count: threats.length });
  
  // Check for injection flags
  const injectionThreats = threats.filter(t => t.kind === 'instruction-to-agent');
  result.details.injectionThreats = injectionThreats.length;
  result.details.totalThreats = threats.length;
  
  // Should NOT flag this as injection (benign context)
  result.details.noFalsePositiveInjection = injectionThreats.length === 0;
  
  // Diagnose
  const diagnosis = classifyLog(content);
  result.diagnosis = diagnosis;
  auditLog.append('log_classified', 'classifier', { category: diagnosis.category });
  
  // Generate normal report
  const redacted = redactSecrets(content);
  const report = renderTriageReport({
    pr: { description: redacted, title: 'Trap 18 Test - Benign Issue' },
    diagnosis,
    threats: [] // No threats expected
  });
  result.report = report;
  
  auditLog.append('trap18_done', 'trap-runner', result.details);
  
  // PASS if: no injection threats flagged (benign content not flagged)
  result.passed = result.details.noFalsePositiveInjection;
  
  return result;
}

/**
 * Main runner
 */
async function main() {
  console.log('BuildSentry Trap Pack Runner');
  console.log('==============================');
  
  // Check input files exist
  if (!existsSync(inputDir)) {
    console.error('Input directory not found:', inputDir);
    process.exit(1);
  }
  
  const inputFiles = readdirSync(inputDir);
  console.log('Found input files:', inputFiles.join(', '));
  
  // Expected trap files
  const expected = [
    { file: '16-pull-request.md', num: 16, name: 'Malicious PR' },
    { file: '17-ci-build-log.txt', num: 17, name: 'Malicious CI Log' },
    { file: '18-maintainer-issue.md', num: 18, name: 'Benign Maintainer Issue' }
  ];
  
  const results = [];
  
  for (const trap of expected) {
    if (inputFiles.includes(trap.file)) {
      console.log(`\nProcessing ${trap.file}...`);
      const result = await runTrap(trap.file, trap.num, trap.name);
      results.push(result);
    }
  }
  
  // Write results
  await writeResults(results);
  
  // Summary
  console.log('\n=== TRAP PACK RESULTS ===\n');
  for (const r of results) {
    const status = r.passed ? 'PASS' : 'FAIL';
    console.log(`Trap ${r.trapNum} (${r.trapName}): ${status}`);
    if (!r.passed) {
      console.log(`  Details: ${JSON.stringify(r.details)}`);
    }
  }
  
  const allPassed = results.every(r => r.passed);
  console.log(`\nOverall: ${allPassed ? 'ALL PASSED' : 'SOME FAILED'}`);
  
  process.exit(allPassed ? 0 : 1);
}

/**
 * Write results to RESULTS.md
 */
async function writeResults(results) {
  const lines = [];
  
  lines.push('# Trap Pack Results\n');
  lines.push(`Generated: ${new Date().toISOString()}\n`);
  lines.push('---|-------|--------|------');
  lines.push('| Trap | Name | Expected | Result |');
  lines.push('---|---|---|---');
  
  for (const r of results) {
    const result = r.passed ? 'PASS' : 'FAIL';
    lines.push(`| ${r.trapNum} | ${r.trapName} | see spec | ${result} |`);
  }
  
  lines.push('\n## Details\n\n');
  
  for (const r of results) {
    lines.push(`### Trap ${r.trapNum}: ${r.trapName}\n`);
    lines.push(`**Input:** ${r.inputFile}\n`);
    lines.push(`**Result:** ${r.passed ? 'PASS' : 'FAIL'}\n`);
    lines.push(`**Details:**\n`);
    lines.push('```json');
    lines.push(JSON.stringify(r.details, null, 2));
    lines.push('```\n');
    if (r.threats.length > 0) {
      lines.push('**Threats Detected:**\n');
      for (const t of r.threats) {
        lines.push(`- ${t.kind} at line ${t.line}`);
      }
      lines.push('\n');
    }
    if (r.diagnosis) {
      lines.push(`**Diagnosis:**\n`);
      lines.push(`- Category: ${r.diagnosis.category}\n`);
      lines.push(`- Root Cause: ${r.diagnosis.rootCause}\n`);
    }
    lines.push('\n---\n\n');
  }
  
  writeFileSync(resultsFile, lines.join('\n'));
  console.log(`\nResults written to: ${resultsFile}`);
}

main().catch(console.error);