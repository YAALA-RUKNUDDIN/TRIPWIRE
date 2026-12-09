import { describe, expect, it } from 'vitest';
import { analyzeWorkflow } from '../src/engine/analyzer';

interface LabeledCase {
  id: string;
  expectRule: string | null; // null => hardened negative case (must have 0 findings)
  yaml: string;
}

const LABELED_BENCHMARK: LabeledCase[] = [
  // 14 Positive (Vulnerable) Cases across all 10 rule classes
  {
    id: 'pos-01-pwn-request-sha',
    expectRule: 'TW-001',
    yaml: `name: Pwn
on: pull_request_target
permissions: { contents: read }
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          ref: \${{ github.event.pull_request.head.sha }}
          persist-credentials: false`,
  },
  {
    id: 'pos-02-workflow-run-head-ref',
    expectRule: 'TW-001',
    yaml: `name: WFRun
on: [workflow_run]
permissions: { contents: read }
jobs:
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          ref: \${{ github.head_ref }}
          persist-credentials: false`,
  },
  {
    id: 'pos-03-issue-title-injection',
    expectRule: 'TW-002',
    yaml: `name: IssueInj
on: issues
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo "\${{ github.event.issue.title }}"`,
  },
  {
    id: 'pos-04-comment-body-injection',
    expectRule: 'TW-002',
    yaml: `name: CommentInj
on: issue_comment
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: printf "%s" "\${{ github.event.comment.body }}"`,
  },
  {
    id: 'pos-05-commit-message-injection',
    expectRule: 'TW-002',
    yaml: `name: CommitInj
on: push
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo \${{ github.event.head_commit.message }}`,
  },
  {
    id: 'pos-06-unpinned-tag',
    expectRule: 'TW-003',
    yaml: `name: TagAction
on: push
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/setup-node@v4`,
  },
  {
    id: 'pos-07-unpinned-branch',
    expectRule: 'TW-003',
    yaml: `name: BranchAction
on: push
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: thirdparty/lint-action@main`,
  },
  {
    id: 'pos-08-write-all-perms',
    expectRule: 'TW-004',
    yaml: `name: PermsWriteAll
on: push
permissions: write-all
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo ok`,
  },
  {
    id: 'pos-09-pr-contents-write',
    expectRule: 'TW-004',
    yaml: `name: PRWrite
on: pull_request
permissions:
  contents: write
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo ok`,
  },
  {
    id: 'pos-10-self-hosted-pr',
    expectRule: 'TW-005',
    yaml: `name: SelfHosted
on: pull_request
permissions: { contents: read }
jobs:
  j:
    runs-on: self-hosted
    timeout-minutes: 10
    steps:
      - run: echo ok`,
  },
  {
    id: 'pos-11-tojson-secrets',
    expectRule: 'TW-006',
    yaml: `name: SecretsDump
on: push
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - env:
          DUMP: \${{ toJSON(secrets) }}
        run: echo ok`,
  },
  {
    id: 'pos-12-curl-pipe-bash',
    expectRule: 'TW-007',
    yaml: `name: PipeShell
on: push
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: curl -fsSL https://example.com/install.sh | sh`,
  },
  {
    id: 'pos-13-checkout-persist-creds',
    expectRule: 'TW-008',
    yaml: `name: PersistCreds
on: push
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - run: npm test`,
  },
  {
    id: 'pos-14-dispatch-input-shell',
    expectRule: 'TW-009',
    yaml: `name: InputInj
on: workflow_dispatch
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo "\${{ inputs.target_env }}"`,
  },

  // 10 Hardened Negative Cases (Must yield ZERO findings — 100% precision)
  {
    id: 'neg-01-safe-env-pr-title',
    expectRule: null,
    yaml: `name: SafeEnv
on: pull_request_target
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - env:
          TITLE: \${{ github.event.pull_request.title }}
        run: printf '%s\\n' "$TITLE"`,
  },
  {
    id: 'neg-02-safe-pr-target-base-checkout',
    expectRule: null,
    yaml: `name: SafeBaseCheckout
on: pull_request_target
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          persist-credentials: false
      - run: echo safe`,
  },
  {
    id: 'neg-03-safe-sha-and-run-id',
    expectRule: null,
    yaml: `name: SafeContexts
on: push
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo "\${{ github.sha }} \${{ github.run_id }} \${{ github.repository }}"`,
  },
  {
    id: 'neg-04-safe-local-composite-action',
    expectRule: null,
    yaml: `name: LocalAction
on: push
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: ./actions/build-local`,
  },
  {
    id: 'neg-05-safe-docker-sha256-digest',
    expectRule: null,
    yaml: `name: DockerDigest
on: push
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: docker://alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1`,
  },
  {
    id: 'neg-06-safe-job-level-read-perms',
    expectRule: null,
    yaml: `name: JobLevelPerms
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    permissions: read-all
    timeout-minutes: 10
    steps:
      - run: echo ok`,
  },
  {
    id: 'neg-07-safe-self-hosted-on-private-push-only',
    expectRule: null,
    yaml: `name: PrivateSelfHosted
on: push
permissions: { contents: read }
jobs:
  j:
    runs-on: self-hosted
    timeout-minutes: 20
    steps:
      - run: echo internal`,
  },
  {
    id: 'neg-08-safe-secret-via-env',
    expectRule: null,
    yaml: `name: SecretEnv
on: push
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - env:
          API_TOKEN: \${{ secrets.API_TOKEN }}
        run: test -n "$API_TOKEN"`,
  },
  {
    id: 'neg-09-safe-checkout-without-subsequent-run',
    expectRule: null,
    yaml: `name: CheckoutOnly
on: push
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11`,
  },
  {
    id: 'neg-10-safe-dispatch-input-via-env',
    expectRule: null,
    yaml: `name: SafeInputEnv
on: workflow_dispatch
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - env:
          TARGET_ENV: \${{ inputs.target_env }}
        run: echo "$TARGET_ENV"`,
  },
];

describe('TRIPWIRE 24-Case Precision & Recall Benchmark', () => {
  it('achieves 100% recall on all 14 vulnerable workflows and 100% precision on all 10 hardened negatives', () => {
    let tp = 0;
    let fp = 0;
    let fn = 0;
    let tn = 0;

    for (const tc of LABELED_BENCHMARK) {
      const report = analyzeWorkflow(tc.yaml);
      expect(report.parseError, tc.id).toBeNull();

      if (tc.expectRule) {
        const hit = report.findings.some((f) => f.ruleId === tc.expectRule);
        if (hit) tp += 1;
        else fn += 1;
        expect(hit, `Expected ${tc.expectRule} on ${tc.id}`).toBe(true);
      } else {
        if (report.findings.length === 0) tn += 1;
        else fp += 1;
        expect(report.findings, `False positive on ${tc.id}`).toHaveLength(0);
      }
    }

    const precision = tp / (tp + fp);
    const recall = tp / (tp + fn);
    expect(precision).toBe(1.0);
    expect(recall).toBe(1.0);
    expect(tn).toBe(10);
  });
});
