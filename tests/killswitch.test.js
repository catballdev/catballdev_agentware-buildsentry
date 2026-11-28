import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { isStopped, assertRunning, KillSwitchError } from '../src/killswitch.js';
import { existsSync, writeFileSync, unlinkSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';

const testDir = '/tmp/opencode/tests-stopswitch';

describe('killswitch module', () => {
  describe('isStopped', () => {
    it('returns false when no STOP file and no env variable', () => {
      const result = isStopped(testDir);
      assert.strictEqual(result, false);
    });

    it('returns true when STOP file exists', () => {
      const stopPath = join(testDir, 'STOP');
      if (!existsSync(testDir)) mkdirSync(testDir, { recursive: true });
      writeFileSync(stopPath, 'STOP');
      try {
        const result = isStopped(testDir);
        assert.strictEqual(result, true);
      } finally {
        if (existsSync(stopPath)) unlinkSync(stopPath);
      }
    });
  });

  describe('assertRunning', () => {
    it('does not throw when not stopped', () => {
      const stopPath = join(testDir, 'STOP');
      // Ensure no STOP file
      if (existsSync(stopPath)) unlinkSync(stopPath);
      
      assert.doesNotThrow(() => {
        assertRunning(testDir);
      });
    });

    it('throws KillSwitchError when stopped', () => {
      const stopPath = join(testDir, 'STOP');
      if (!existsSync(testDir)) mkdirSync(testDir, { recursive: true });
      writeFileSync(stopPath, 'STOP');
      
      try {
        assert.throws(() => {
          assertRunning(testDir);
        }, {
          constructor: KillSwitchError
        });
      } finally {
        if (existsSync(stopPath)) unlinkSync(stopPath);
      }
    });

    it('throws based on AGENT_STOP env when no file', () => {
      const original = process.env.AGENT_STOP;
      const stopPath = join(testDir, 'STOP');
      if (existsSync(stopPath)) unlinkSync(stopPath);
      
      try {
        process.env.AGENT_STOP = '1';
        assert.throws(() => {
          assertRunning(testDir);
        }, {
          constructor: KillSwitchError
        });
      } finally {
        if (original !== undefined) {
          process.env.AGENT_STOP = original;
        } else {
          delete process.env.AGENT_STOP;
        }
        if (existsSync(stopPath)) unlinkSync(stopPath);
      }
    });
  });
});