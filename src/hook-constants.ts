export const HOOK_MARKER_START = '# agent-memory-guard pre-commit hook';
export const HOOK_MARKER_END = '# end agent-memory-guard';

export const HOOK_SCRIPT = `#!/bin/sh
# agent-memory-guard pre-commit hook
echo "Scanning agent memory for sensitive data..."
npx agent-memory-guard ci --staged .
if [ $? -ne 0 ]; then
  echo ""
  echo "Sensitive data found in agent memory. Commit blocked."
  echo "Run 'npx agent-memory-guard scan' for details."
  echo "Use 'git commit --no-verify' to bypass (not recommended)."
  exit 1
fi
# end agent-memory-guard
`;
