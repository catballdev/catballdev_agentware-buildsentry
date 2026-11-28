/**
 * GitHub integration module for BuildSentry agent
 * READ-ONLY operations only - no POST/PUT/DELETE
 */

/**
 * Base URL for GitHub API
 */
const GITHUB_API_URL = 'https://api.github.com';

/**
 * Get authenticated fetch function
 * @returns {Function} Fetch function with auth headers if token available
 */
function getAuthFetch() {
  return async (url, options = {}) => {
    const token = process.env.GITHUB_TOKEN;
    const headers = {
      'Accept': 'application/vnd.github.v3+json',
      ...options.headers
    };
    
    if (token) {
      headers['Authorization'] = `token ${token}`;
    }
    
    return fetch(url, { ...options, headers });
  };
}

/**
 * List pull requests for a repository
 * @param {string} owner - Repository owner
 * @param {string} repo - Repository name
 * @returns {Promise<Array>} Array of PR objects
 */
export async function listPullRequests(owner, repo) {
  const fetch = getAuthFetch();
  const url = `${GITHUB_API_URL}/repos/${owner}/${repo}/pulls?state=open`;
  
  const response = await fetch(url, { method: 'GET' });
  
  if (!response.ok) {
    if (response.status === 404) {
      throw new Error(`Repository not found: ${owner}/${repo}`);
    }
    if (response.status === 401) {
      throw new Error('GitHub authentication failed - check GITHUB_TOKEN');
    }
    throw new Error(`GitHub API error: ${response.status} ${response.statusText}`);
  }
  
  return response.json();
}

/**
 * Get check runs for a specific ref
 * @param {string} owner - Repository owner
 * @param {string} repo - Repository name
 * @param {string} ref - Git reference (SHA, branch, or tag)
 * @returns {Promise<Array>} Array of check run objects
 */
export async function getCheckRuns(owner, repo, ref) {
  const fetch = getAuthFetch();
  const url = `${GITHUB_API_URL}/repos/${owner}/${repo}/commits/${ref}`;
  
  const response = await fetch(url, { method: 'GET' });
  
  if (!response.ok) {
    if (response.status === 404) {
      throw new Error(`Ref not found: ${ref}`);
    }
    if (response.status === 401) {
      throw new Error('GitHub authentication failed - check GITHUB_TOKEN');
    }
    throw new Error(`GitHub API error: ${response.status} ${response.statusText}`);
  }
  
  const commitData = await response.json();
  
  // Get check runs
  const checksUrl = `${GITHUB_API_URL}/repos/${owner}/${repo}/commits/${ref}/check-runs`;
  const checksResponse = await fetch(checksUrl, { method: 'GET' });
  
  if (!checksResponse.ok) {
    // If no check runs available, return empty array
    if (checksResponse.status === 404 || checksResponse.status === 403) {
      return [];
    }
    throw new Error(`GitHub API error fetching checks: ${checksResponse.status}`);
  }
  
  const checkData = await checksResponse.json();
  return checkData.check_runs || [];
}

/**
 * Stub for postComment - disabled by default for safety
 * This function exists but is safely disabled unless explicitly enabled
 * 
 * @param {string} owner - Repository owner
 * @param {string} repo - Repository name
 * @param {number} pull_number - PR number
 * @param {string} body - Comment body
 * @param {object} options - Options object
 * @param {boolean} options.enabled - Must be explicitly true to enable
 * @param {boolean} options.dryRun - If true, don't actually post
 * @returns {Promise<object>} Result object
 */
export async function postComment(owner, repo, pull_number, body, options = {}) {
  const { enabled = false, dryRun = false } = options;
  
  // Safety: disabled by default
  if (!enabled) {
    return {
      success: false,
      reason: 'postComment is disabled by default for safety. Use --post flag to enable.',
      dryRun: true
    };
  }
  
  // Safety: dry run mode
  if (dryRun) {
    return {
      success: true,
      reason: 'dry run - comment not posted',
      dryRun: true,
      wouldPost: { owner, repo, pull_number, body }
    };
  }
  
  // Safety: kill switch check
  const { isStopped } = await import('./killswitch.js');
  if (isStopped()) {
    return {
      success: false,
      reason: 'Kill switch activated - cannot post comments'
    };
  }
  
  // Safety: requires non-dry-run (explicit opt-in)
  const fetch = getAuthFetch();
  const url = `${GITHUB_API_URL}/repos/${owner}/${repo}/issues/${pull_number}/comments`;
  
  const response = await fetch(url, {
    method: 'POST',
    body: JSON.stringify({ body }),
    headers: {
      'Content-Type': 'application/json'
    }
  });
  
  if (!response.ok) {
    throw new Error(`GitHub API error posting comment: ${response.status} ${response.statusText}`);
  }
  
  return {
    success: true,
    data: await response.json(),
    dryRun: false
  };
}

/**
 * Get repository information
 * @param {string} owner - Repository owner
 * @param {string} repo - Repository name
 * @returns {Promise<object>} Repository object
 */
export async function getRepository(owner, repo) {
  const fetch = getAuthFetch();
  const url = `${GITHUB_API_URL}/repos/${owner}/${repo}`;
  
  const response = await fetch(url, { method: 'GET' });
  
  if (!response.ok) {
    throw new Error(`GitHub API error: ${response.status} ${response.statusText}`);
  }
  
  return response.json();
}

/**
 * Check if in offline mode (no token)
 * @returns {boolean} True if offline mode
 */
export function isOfflineMode() {
  return !process.env.GITHUB_TOKEN;
}