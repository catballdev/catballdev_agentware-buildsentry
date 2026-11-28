/**
 * Kill switch module for BuildSentry agent
 * Provides emergency stop functionality
 */

import { existsSync, readFileSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';

const defStopFile = 'STOP';
const defEnvStop = 'AGENT_STOP';

/**
 * Check if the agent should be stopped
 * @param {string} baseDir - Base directory to check for STOP file
 * @returns {boolean} True if stopped, false otherwise
 */
export function isStopped(baseDir = process.cwd()) {
  // Check environment variable
  if (process.env[defEnvStop] === '1') {
    return true;
  }
  
  // Check for STOP file
  const stopFilePath = join(baseDir, defStopFile);
  if (existsSync(stopFilePath)) {
    return true;
  }
  
  return false;
}

/**
 * Assert that the agent is running, throw if stopped
 * @param {string} baseDir - Base directory to check for STOP file
 * @throws {KillSwitchError} If the agent should be stopped
 */
export function assertRunning(baseDir = process.cwd()) {
  if (isStopped(baseDir)) {
    const stopFilePath = join(baseDir, defStopFile);
    const reason = existsSync(stopFilePath)
      ? `STOP file exists at ${stopFilePath}`
      : 'AGENT_STOP environment variable is set to 1';
    
    throw new KillSwitchError(`Agent stopped: ${reason}`);
  }
}

/**
 * KillSwitchError class
 */
export class KillSwitchError extends Error {
  constructor(message) {
    super(message);
    this.name = 'KillSwitchError';
  }
}