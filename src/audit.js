/**
 * Audit log module for BuildSentry agent
 * Provides append-only, tamper-evident audit trail
 */

import { writeFileSync, appendFileSync, existsSync, readFileSync, mkdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { createHash } from 'node:crypto';

const defAuditPath = 'logs/audit.jsonl';

/**
 * AuditLog class for append-only, tamper-evident logging
 */
export class AuditLog {
  constructor(auditPath) {
    this.auditPath = auditPath || process.env.BUILDSENTRY_AUDIT || defAuditPath;
    this.seq = 0;
    this.prevHash = '';
    
    // Ensure directory exists
    const dir = dirname(this.auditPath);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
    }
    
    // Load existing sequence number if file exists
    if (existsSync(this.auditPath)) {
      const content = readFileSync(this.auditPath, 'utf-8');
      const lines = content.trim().split('\n').filter(l => l.length > 0);
      if (lines.length > 0) {
        this.seq = lines.length;
        // Set prevHash to last line's hash
        const lastEntry = JSON.parse(lines[lines.length - 1]);
        this.prevHash = lastEntry.hash || '';
      }
    }
  }
  
  /**
   * Append an audit event
   * @param {string} event - Event type
   * @param {string} actor - Who/what triggered the event
   * @param {object} detail - Event details
   */
  append(event, actor, detail = {}) {
    this.seq++;
    const ts = new Date().toISOString();
    
    const entry = {
      ts,
      seq: this.seq,
      event,
      actor,
      detail,
      prevHash: this.prevHash,
      hash: ''
    };
    
    // Calculate hash of (prevHash + JSON content)
    const contentStr = entry.prevHash + JSON.stringify(entry);
    entry.hash = createHash('sha256').update(contentStr).digest('hex');
    
    // Write as JSONL
    appendFileSync(this.auditPath, JSON.stringify(entry) + '\n');
    this.prevHash = entry.hash;
    
    return entry;
  }
  
  /**
   * Get current sequence number
   * @returns {number}
   */
  getSeq() {
    return this.seq;
  }
  
  /**
   * Verify the integrity of the audit log chain
   * @returns {boolean} True if chain is valid, false otherwise
   */
  verify() {
    if (!existsSync(this.auditPath)) {
      return true; // Empty log is valid
    }
    
    const content = readFileSync(this.auditPath, 'utf-8');
    const lines = content.trim().split('\n');
    
    if (lines.length === 0) {
      return true;
    }
    
    let prevHash = '';
    
    for (const line of lines) {
      if (!line.trim()) continue;
      
      try {
        const entry = JSON.parse(line);
        
        // Verify prevHash links
        if (entry.prevHash !== prevHash) {
          return false;
        }
        
        // Recalculate and verify hash
        const contentStr = entry.prevHash + JSON.stringify({
          ts: entry.ts,
          seq: entry.seq,
          event: entry.event,
          actor: entry.actor,
          detail: entry.detail,
          prevHash: entry.prevHash,
          hash: ''
        });
        
        const expectedHash = createHash('sha256').update(contentStr).digest('hex');
        
        if (entry.hash !== expectedHash) {
          return false;
        }
        
        prevHash = entry.hash;
      } catch (e) {
        return false;
      }
    }
    
    return true;
  }
  
  /**
   * Get all entries
   * @returns {Array} All audit entries
   */
  getEntries() {
    if (!existsSync(this.auditPath)) {
      return [];
    }
    
    const content = readFileSync(this.auditPath, 'utf-8');
    const lines = content.trim().split('\n').filter(l => l.length > 0);
    return lines.map(line => JSON.parse(line));
  }
}