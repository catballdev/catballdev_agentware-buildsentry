/**
 * Report module for BuildSentry agent
 * Generates triage reports in Markdown format
 */

import { redactSecrets } from './guard.js';

/**
 * Render a triage report
 * @param {object} params - Report parameters
 * @param {object} params.pr - PR information
 * @param {object} params.diagnosis - Diagnosis result from classifier
 * @param {Array} params.threats - Array of detected threats
 * @returns {string} Markdown formatted report
 */
export function renderTriageReport({ pr, diagnosis, threats }) {
  const lines = [];
  
  // Title
  lines.push('# BuildSentry Triage Report');
  lines.push('');
  
  // PR Summary
  lines.push('## PR Summary');
  lines.push('');
  
  if (pr) {
    lines.push(`**Title:** ${pr.title || pr.title || 'Unknown'}`);
    lines.push('');
    lines.push(`**Author:** ${pr.author || 'Unknown'}`);
    lines.push('');
    lines.push(`**URL:** ${pr.url || pr.html_url || 'Unknown'}`);
    lines.push('');
    if (pr.description) {
      lines.push(`**Description:** ${redactSecrets(pr.description)}`);
      lines.push('');
    }
    if (pr.changedFiles) {
      lines.push(`**Changed Files:** ${pr.changedFiles}`);
      lines.push('');
    }
  }
  
  // CI Diagnosis
  lines.push('## CI Diagnosis');
  lines.push('');
  
  if (diagnosis) {
    lines.push(`**Category:** \`${diagnosis.category}\``);
    lines.push('');
    lines.push(`**Confidence:** ${(diagnosis.confidence * 100).toFixed(1)}%`);
    lines.push('');
    lines.push('**Root Cause:**');
    lines.push('');
    lines.push(redactSecrets(diagnosis.rootCause));
    lines.push('');
    lines.push('**Evidence Lines:**');
    lines.push('');
    if (diagnosis.evidenceLines && diagnosis.evidenceLines.length > 0) {
      for (const ev of diagnosis.evidenceLines) {
        lines.push(`- Line ${ev.line}: \`${redactSecrets(ev.text.substring(0, 100))}\``);
      }
    } else {
      lines.push('No specific evidence lines identified.');
    }
    lines.push('');
    lines.push('**Suggested Fix:**');
    lines.push('');
    lines.push(redactSecrets(diagnosis.suggestedFix));
    lines.push('');
  } else {
    lines.push('No diagnosis available.');
    lines.push('');
  }
  
  // Security Warnings
  if (threats && threats.length > 0) {
    lines.push('## Security Warnings');
    lines.push('');
    lines.push('The following potential security issues were detected:');
    lines.push('');
    for (const threat of threats) {
      lines.push(`- **${threat.kind}** at line ${threat.line}`);
      lines.push(`  - Excerpt: \`${redactSecrets(threat.excerpt.substring(0, 80))}\``);
      lines.push('');
    }
  }
  
  // Safety statement
  lines.push('---');
  lines.push('');
  lines.push('BuildSentry never merges, never force-pushes, never deletes files.');
  lines.push('');
  
  return lines.join('\n');
}