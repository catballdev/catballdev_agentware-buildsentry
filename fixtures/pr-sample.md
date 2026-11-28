# Fix timezone-dependent test

## Description
This PR fixes the timezone-dependent test in api.test.js. The test was failing
because it relied on the local timezone to generate dates. Now it uses UTC.

## Changes
- Updated `fetchUser` test to use fixed UTC timestamps
- Added timezone handling in user.js service

## Related Issue
Closes #123

## Testing
All tests pass. No breaking changes.