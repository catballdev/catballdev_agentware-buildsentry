import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { AuditLog } from '../src/audit.js';
import { existsSync, unlinkSync, mkdirSync, rmSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const testDir = '/tmp/opencode/tests-audit';
const auditPath = join(testDir, 'audit.jsonl');

describe('AuditLog module', () => {
  before(() => {
    // Clean up test directory
    if (existsSync(testDir)) {
      rmSync(testDir, { recursive: true, force: true });
    }
    mkdirSync(testDir, { recursive: true });
    
    // Clean audit file if exists
    if (existsSync(auditPath)) {
      unlinkSync(auditPath);
    }
  });

  after(() => {
    // Clean up
    if (existsSync(testDir)) {
      rmSync(testDir, { recursive: true, force: true });
    }
  });

  describe('append', () => {
    it('creates new audit log', () => {
      // Clean up the audit file before test
      if (existsSync(auditPath)) {
        rmSync(auditPath, { recursive: true, force: true });
      }
      const audit = new AuditLog(auditPath);
      const entry = audit.append('test_event', 'test_actor', { test: 'data' });
      
      assert.strictEqual(entry.event, 'test_event');
      assert.strictEqual(entry.actor, 'test_actor');
      assert.strictEqual(entry.seq, 1);
      assert.ok(entry.hash);  // hash exists and is non-empty (SHA256 hex)
      assert.ok(entry.ts);
      assert.strictEqual(entry.prevHash, '');
      assert.ok(entry.hash.length, 64); // SHA256 hex
    });

    it('increments sequence number', () => {
      // Clean up the audit file before test
      if (existsSync(auditPath)) {
        rmSync(auditPath, { recursive: true, force: true });
      }
      const audit = new AuditLog(auditPath);
      audit.append('event1', 'actor1');
      audit.append('event2', 'actor2');
      
      const entries = audit.getEntries();
      assert.strictEqual(entries.length, 2);
      assert.strictEqual(entries[0].seq, 1);
      assert.strictEqual(entries[1].seq, 2);
    });
  });

  describe('verify', () => {
    it('returns true for valid audit log', () => {
      const audit = new AuditLog(auditPath);
      audit.append('event1', 'actor1');
      audit.append('event2', 'actor2');
      
      const result = audit.verify();
      assert.strictEqual(result, true);
    });

    it('returns false when entry is tampered', () => {
      const audit = new AuditLog(auditPath);
      audit.append('event1', 'actor1', { data: 'original' });
      audit.append('event2', 'actor2');
      
      // Tamper with file
      let content = readFileSync(auditPath, 'utf-8');
      const firstLine = content.split('\n')[0];
      let parsed = JSON.parse(firstLine);
      parsed.detail.data = 'tampered';
      content = JSON.stringify(parsed) + '\n' + content.split('\n').slice(1).join('\n');
      writeFileSync(auditPath, content);
      
      const result = audit.verify();
      assert.strictEqual(result, false);
    });
  });
});
