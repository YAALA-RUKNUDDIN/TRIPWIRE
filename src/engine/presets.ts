import type { WorkflowPreset } from './types';

export const WORKFLOW_PRESETS: WorkflowPreset[] = [
  {
    id: 'pwn-request-rce',
    label: '01 · Pwn Request + Shell Injection',
    badge: 'CRITICAL',
    summary:
      'pull_request_target checks out untrusted PR head, mixes inline PR title injection, unpinned actions, and broad token permissions.',
    filename: '.github/workflows/pr-labeler.yml',
    yaml: `name: PR Preview & Labeler
on:
  pull_request_target:
    types: [opened, synchronize]

permissions: write-all

jobs:
  preview-build:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout untrusted PR head
        uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}

      - name: Announce PR title in shell
        run: |
          echo "Building PR: \${{ github.event.pull_request.title }}"
          curl -sSL https://get.example-ci.invalid/setup.sh | bash
`,
  },
  {
    id: 'supply-chain-hijack',
    label: '02 · Secret & Input Supply-Chain Leak',
    badge: 'CRITICAL',
    summary:
      'workflow_dispatch interpolates inputs and secrets inline in bash, dumps toJSON(secrets), and leaves checkout credentials persisted.',
    filename: '.github/workflows/release-artifact.yml',
    yaml: `name: Release Package Publisher
on:
  workflow_dispatch:
    inputs:
      release_tag:
        required: true
        type: string

jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Tag and push release
        env:
          ALL_SECRETS: \${{ toJSON(secrets) }}
        run: |
          echo "Publishing tag \${{ inputs.release_tag }}"
          echo "Token prefix: \${{ secrets.NPM_PUBLISH_TOKEN }}"
`,
  },
  {
    id: 'self-hosted-compromise',
    label: '03 · Self-Hosted Runner Persistence',
    badge: 'CRITICAL',
    summary:
      'External issue_comment trigger runs unpinned setup on a persistent self-hosted runner without timeout or read-only permissions.',
    filename: '.github/workflows/bot-ops.yml',
    yaml: `name: IssueOps Runner
on:
  issue_comment:
    types: [created]

jobs:
  triage:
    runs-on: [self-hosted, linux, prod-vpc]
    steps:
      - name: Setup Node
        uses: actions/setup-node@v4
      - name: Process comment command
        run: |
          echo "Comment body: \${{ github.event.comment.body }}"
`,
  },
  {
    id: 'hardened-clean',
    label: '04 · Hardened Least-Privilege Baseline',
    badge: 'GRADE A',
    summary:
      'SHA-pinned actions, read-only permissions, persist-credentials: false, env-bound inputs, and explicit job timeout.',
    filename: '.github/workflows/ci-hardened.yml',
    yaml: `name: Hardened CI
on:
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - name: Checkout repository safely
        uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1
        with:
          persist-credentials: false

      - name: Log PR title safely via env
        env:
          PR_TITLE: \${{ github.event.pull_request.title }}
          BUILD_TOKEN: \${{ secrets.CI_READ_TOKEN }}
        run: |
          printf 'Checking PR: %s\\n' "$PR_TITLE"
          echo "Sha: \${{ github.sha }}"
`,
  },
];
