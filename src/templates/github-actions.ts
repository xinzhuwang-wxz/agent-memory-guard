export const GITHUB_ACTIONS_WORKFLOW = `name: Agent Memory Guard
on:
  push:
    branches: [main, master]
  pull_request:
    branches: [main, master]
  schedule:
    - cron: '0 6 * * 1'  # Weekly Monday 6am

permissions:
  security-events: write
  contents: read

jobs:
  memory-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: '18'

      - name: Scan agent memory
        run: npx agent-memory-guard scan --sarif > results.sarif
        continue-on-error: true

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif

      - name: Check for critical findings
        run: npx agent-memory-guard ci --preset balanced
`;
