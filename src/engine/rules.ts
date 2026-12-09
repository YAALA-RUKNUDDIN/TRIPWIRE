import { isMap, isNode, isPair, isScalar, isSeq, LineCounter, Node, parseDocument } from 'yaml';
import type { Finding, RuleMetadata } from './types';

export const RULE_CATALOG: Record<string, RuleMetadata> = {
  'TW-001': {
    id: 'TW-001',
    title: 'Privileged Trigger Checking Out Untrusted PR Head (Pwn Request)',
    severity: 'CRITICAL',
    cwe: 'CWE-829',
    owaspCicd: 'CICD-SEC-4',
    summary:
      'pull_request_target or workflow_run checks out untrusted pull request head code in a privileged repository context.',
    remediationHint:
      'Remove the PR head ref override or move untrusted build/test execution to an unprivileged pull_request workflow.',
    autoFixable: false,
  },
  'TW-002': {
    id: 'TW-002',
    title: 'Shell Script Injection via Untrusted GitHub Context',
    severity: 'CRITICAL',
    cwe: 'CWE-78',
    owaspCicd: 'CICD-SEC-1',
    summary:
      'Attacker-controlled metadata (issue/PR title, body, comment, branch name, commit message) is interpolated directly inside a shell run: command.',
    remediationHint:
      'Bind the expression to a step env: variable and reference "$VAR" inside double quotes in run:.',
    autoFixable: true,
  },
  'TW-003': {
    id: 'TW-003',
    title: 'Unpinned Third-Party Action Reference',
    severity: 'HIGH',
    cwe: 'CWE-829',
    owaspCicd: 'CICD-SEC-8',
    summary:
      'Action uses a mutable branch or tag reference instead of an immutable 40-character commit SHA.',
    remediationHint: 'Pin uses: to a full 40-hex commit SHA with a version comment.',
    autoFixable: false,
  },
  'TW-004': {
    id: 'TW-004',
    title: 'Missing or Over-Privileged GITHUB_TOKEN Permissions',
    severity: 'HIGH',
    cwe: 'CWE-250',
    owaspCicd: 'CICD-SEC-6',
    summary:
      'Workflow omits an explicit least-privilege permissions: block or grants broad write scopes to untrusted triggers.',
    remediationHint: 'Declare top-level `permissions: { contents: read }` and elevate only specific jobs.',
    autoFixable: true,
  },
  'TW-005': {
    id: 'TW-005',
    title: 'Self-Hosted Runner Exposed to Untrusted Public Triggers',
    severity: 'CRITICAL',
    cwe: 'CWE-269',
    owaspCicd: 'CICD-SEC-7',
    summary:
      'Persistent self-hosted runner executes jobs triggered by external pull requests or issue comments, enabling lateral host persistence.',
    remediationHint: 'Use ephemeral GitHub-hosted runners (`ubuntu-latest`) for public/PR triggers.',
    autoFixable: false,
  },
  'TW-006': {
    id: 'TW-006',
    title: 'Secret Exposure in Shell Command or JSON Serialization',
    severity: 'HIGH',
    cwe: 'CWE-200',
    owaspCicd: 'CICD-SEC-6',
    summary:
      'Secrets are serialized with toJSON(secrets) or interpolated directly into run: commands instead of mapped via env:.',
    remediationHint: 'Never serialize `toJSON(secrets)`; map individual secrets through step `env:`.',
    autoFixable: true,
  },
  'TW-007': {
    id: 'TW-007',
    title: 'Unverified Pipe-to-Shell Remote Script Execution',
    severity: 'HIGH',
    cwe: 'CWE-494',
    owaspCicd: 'CICD-SEC-8',
    summary:
      'Remote script downloaded via curl/wget is piped directly into sh/bash without checksum verification.',
    remediationHint: 'Download artifact, verify SHA-256 checksum against a pinned digest, then execute.',
    autoFixable: false,
  },
  'TW-008': {
    id: 'TW-008',
    title: 'actions/checkout Persists Git Credentials Across Subsequent Steps',
    severity: 'MEDIUM',
    cwe: 'CWE-522',
    owaspCicd: 'CICD-SEC-6',
    summary:
      'actions/checkout writes GITHUB_TOKEN into .git/config unless `persist-credentials: false` is set, exposing it to downstream scripts.',
    remediationHint: 'Add `with: { persist-credentials: false }` to actions/checkout.',
    autoFixable: true,
  },
  'TW-009': {
    id: 'TW-009',
    title: 'Workflow Dispatch / Call Input Interpolated Directly in Shell',
    severity: 'MEDIUM',
    cwe: 'CWE-78',
    owaspCicd: 'CICD-SEC-1',
    summary:
      'Caller-supplied `${{ inputs.* }}` value is interpolated directly into a shell command rather than passed safely via env:.',
    remediationHint: 'Bind `${{ inputs.* }}` in step `env:` and reference `"$INPUT_VAR"`.',
    autoFixable: true,
  },
  'TW-010': {
    id: 'TW-010',
    title: 'Job Missing Explicit timeout-minutes Safeguard',
    severity: 'LOW',
    cwe: 'CWE-400',
    owaspCicd: 'CICD-SEC-7',
    summary:
      'Job relies on the default 360-minute runner limit, magnifying runner exhaustion and cryptomining/stall exposure.',
    remediationHint: 'Set explicit `timeout-minutes` (e.g., 15) on every job.',
    autoFixable: true,
  },
};

export const UNTRUSTED_EXPR_PATTERNS: RegExp[] = [
  /github\.event\.issue\.(title|body)/i,
  /github\.event\.pull_request\.(title|body|head\.ref|head\.label)/i,
  /github\.event\.comment\.body/i,
  /github\.event\.review\.body/i,
  /github\.event\.review_comment\.body/i,
  /github\.event\.discussion\.(title|body)/i,
  /github\.event\.pages\.\d+\.page_name/i,
  /github\.event\.commits\[[^\]]*\]\.(message|author\.name|author\.email)/i,
  /github\.event\.head_commit\.(message|author\.name|author\.email)/i,
  /github\.head_ref/i,
];

const PRIVILEGED_TRIGGERS = new Set(['pull_request_target', 'workflow_run']);
const PUBLIC_UNTRUSTED_TRIGGERS = new Set([
  'pull_request',
  'pull_request_target',
  'issue_comment',
  'issues',
  'discussion',
  'discussion_comment',
  'fork',
]);

const EXPR_BLOCK_RE = /\$\{\{([\s\S]*?)\}\}/g;
const SHA40_RE = /^[0-9a-f]{40}$/i;
const PIPE_TO_SHELL_RE = /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b/i;

function nodeToJs(val: unknown): unknown {
  return isNode(val) ? val.toJSON() : val;
}

function getLineSpan(node: unknown, lc: LineCounter, lines: string[]): { line: number; endLine: number; snippet: string } {
  if (!isNode(node) || !node.range) {
    return { line: 1, endLine: 1, snippet: lines[0] ?? '' };
  }
  const start = lc.linePos(node.range[0]);
  const endPos = Math.max(node.range[0], (node.range[1] ?? node.range[0]) - 1);
  const end = lc.linePos(endPos);
  const line = Math.max(1, start.line);
  const endLine = Math.max(line, end.line);
  const snippet = lines.slice(line - 1, Math.min(endLine, line + 2)).join('\n');
  return { line, endLine, snippet };
}

function getMapPair(mapNode: Node | null | undefined, keyName: string) {
  if (!isMap(mapNode)) return null;
  for (const item of mapNode.items) {
    if (isPair(item) && isScalar(item.key) && String(item.key.value) === keyName) {
      return item;
    }
  }
  return null;
}

export function extractTriggers(root: Node | null, rawDocJs: Record<string, unknown>): string[] {
  const rawOn = rawDocJs['on'] ?? rawDocJs['true']; // YAML 1.1 'on' parsed as boolean true fallback
  if (!rawOn) {
    const onPair = getMapPair(root, 'on');
    if (onPair && isScalar(onPair.value)) return [String(onPair.value.value)];
    return [];
  }
  if (typeof rawOn === 'string') return [rawOn];
  if (Array.isArray(rawOn)) return rawOn.map(String);
  if (typeof rawOn === 'object') return Object.keys(rawOn as Record<string, unknown>);
  return [];
}

function makeFinding(
  ruleId: string,
  opts: {
    jobId?: string | null;
    stepName?: string | null;
    line: number;
    endLine: number;
    snippet: string;
    description: string;
    exploitVector: string;
  },
): Finding {
  const meta = RULE_CATALOG[ruleId];
  return {
    id: `${ruleId}-L${opts.line}-${opts.jobId ?? 'root'}`,
    ruleId,
    title: meta.title,
    severity: meta.severity,
    cwe: meta.cwe,
    owaspCicd: meta.owaspCicd,
    jobId: opts.jobId ?? null,
    stepName: opts.stepName ?? null,
    line: opts.line,
    endLine: opts.endLine,
    snippet: opts.snippet,
    description: opts.description,
    exploitVector: opts.exploitVector,
    remediationHint: meta.remediationHint,
    autoFixable: meta.autoFixable,
  };
}

export function evaluateWorkflowRules(yamlText: string): {
  workflowName: string;
  triggers: string[];
  findings: Finding[];
  jobsInfo: Array<{ id: string; runsOn: string; stepCount: number }>;
  parseError: string | null;
} {
  const lc = new LineCounter();
  const doc = parseDocument(yamlText, { lineCounter: lc });
  if (doc.errors && doc.errors.length > 0) {
    return {
      workflowName: 'Invalid YAML',
      triggers: [],
      findings: [],
      jobsInfo: [],
      parseError: doc.errors[0].message,
    };
  }

  const lines = yamlText.split(/\r?\n/);
  const root = doc.contents;
  if (!isMap(root)) {
    return {
      workflowName: 'Empty Workflow',
      triggers: [],
      findings: [],
      jobsInfo: [],
      parseError: 'Workflow root must be a YAML mapping.',
    };
  }

  const jsObj = (doc.toJS() as Record<string, unknown>) || {};
  const workflowName = typeof jsObj.name === 'string' ? jsObj.name : 'Unnamed Workflow';
  const triggers = extractTriggers(root, jsObj);
  const findings: Finding[] = [];

  const hasPrivilegedTrigger = triggers.some((t) => PRIVILEGED_TRIGGERS.has(t));
  const hasPublicTrigger = triggers.some((t) => PUBLIC_UNTRUSTED_TRIGGERS.has(t));

  // TW-004: Top-level permissions check
  const permPair = getMapPair(root, 'permissions');
  const onPair = getMapPair(root, 'on');
  const jobsPair = getMapPair(root, 'jobs');

  if (!permPair) {
    // Check whether ALL jobs explicitly define restrictive permissions
    let allJobsRestrictive = false;
    if (jobsPair && isMap(jobsPair.value) && jobsPair.value.items.length > 0) {
      allJobsRestrictive = jobsPair.value.items.every((jp) => {
        if (!isPair(jp) || !isMap(jp.value)) return false;
        const jPerm = getMapPair(jp.value, 'permissions');
        if (!jPerm) return false;
        const val = nodeToJs(jPerm.value);
        return val === 'read-all' || (typeof val === 'object' && val !== null && !Object.values(val).includes('write'));
      });
    }
    if (!allJobsRestrictive) {
      const span = getLineSpan(onPair?.key ?? root, lc, lines);
      findings.push(
        makeFinding('TW-004', {
          ...span,
          description:
            'No top-level `permissions:` block declared; workflow inherits repository default token permissions.',
          exploitVector:
            'Compromised step or action can push commits, mutate releases, or mint OIDC tokens using over-scoped GITHUB_TOKEN.',
        }),
      );
    }
  } else {
    const permVal = nodeToJs(permPair.value);
    const span = getLineSpan(permPair.value ?? permPair.key, lc, lines);
    if (permVal === 'write-all') {
      findings.push(
        makeFinding('TW-004', {
          ...span,
          description: '`permissions: write-all` grants read/write access across every GitHub API scope.',
          exploitVector: 'Any step or dependency gain full repo write, secrets/packages, and OIDC privileges.',
        }),
      );
    } else if (hasPublicTrigger && typeof permVal === 'object' && permVal !== null) {
      const riskyScopes = Object.entries(permVal as Record<string, unknown>)
        .filter(([k, v]) => v === 'write' && ['contents', 'packages', 'id-token', 'actions', 'security-events'].includes(k))
        .map(([k]) => k);
      if (riskyScopes.length > 0) {
        findings.push(
          makeFinding('TW-004', {
            ...span,
            description: `Untrusted trigger(s) [${triggers.join(', ')}] paired with write permission(s): ${riskyScopes.join(', ')}.`,
            exploitVector: 'Fork PRs or external interactions combined with write scopes enable repository tampering.',
          }),
        );
      }
    }
  }

  // Traverse jobs
  const jobsInfo: Array<{ id: string; runsOn: string; stepCount: number }> = [];
  if (!jobsPair || !isMap(jobsPair.value)) {
    return { workflowName, triggers, findings, jobsInfo, parseError: null };
  }

  for (const jobItem of jobsPair.value.items) {
    if (!isPair(jobItem) || !isScalar(jobItem.key) || !isMap(jobItem.value)) continue;
    const jobId = String(jobItem.key.value);
    const jobMap = jobItem.value;

    // TW-005: Self-hosted runner on untrusted triggers
    const runsOnPair = getMapPair(jobMap, 'runs-on');
    const runsOnVal = nodeToJs(runsOnPair?.value);
    const runsOnStr = Array.isArray(runsOnVal) ? runsOnVal.join(', ') : String(runsOnVal ?? 'ubuntu-latest');
    if (hasPublicTrigger && /self-hosted/i.test(runsOnStr)) {
      const span = getLineSpan(runsOnPair?.value ?? jobItem.key, lc, lines);
      findings.push(
        makeFinding('TW-005', {
          jobId,
          ...span,
          description: `Job '${jobId}' targets self-hosted runner (${runsOnStr}) on public/untrusted trigger(s).`,
          exploitVector:
            'External PR authors can execute arbitrary code on persistent self-hosted runners, plant backdoors, and steal host credentials.',
        }),
      );
    }

    // TW-010: Missing timeout-minutes
    const timeoutPair = getMapPair(jobMap, 'timeout-minutes');
    if (!timeoutPair) {
      const span = getLineSpan(jobItem.key, lc, lines);
      findings.push(
        makeFinding('TW-010', {
          jobId,
          ...span,
          description: `Job '${jobId}' does not specify \`timeout-minutes\` (defaults to 360 minutes).`,
          exploitVector: 'Hung build steps or malicious loops consume runner quota for up to 6 hours.',
        }),
      );
    }

    const stepsPair = getMapPair(jobMap, 'steps');
    const stepNodes = stepsPair && isSeq(stepsPair.value) ? stepsPair.value.items : [];
    jobsInfo.push({ id: jobId, runsOn: runsOnStr, stepCount: stepNodes.length });

    // Pre-scan if job has any `run:` step after a given index (for TW-008)
    const hasRunStepAfter = (idx: number): boolean =>
      stepNodes.slice(idx + 1).some((s) => isMap(s) && getMapPair(s, 'run') !== null);

    stepNodes.forEach((stepNode, stepIdx) => {
      if (!isMap(stepNode)) return;
      const namePair = getMapPair(stepNode, 'name');
      const stepName = namePair && isScalar(namePair.value) ? String(namePair.value.value) : `step-${stepIdx + 1}`;

      const usesPair = getMapPair(stepNode, 'uses');
      const withPair = getMapPair(stepNode, 'with');
      const runPair = getMapPair(stepNode, 'run');

      // Checks on `uses:`
      if (usesPair && isScalar(usesPair.value)) {
        const usesStr = String(usesPair.value.value).trim();
        const span = getLineSpan(usesPair.value, lc, lines);

        // TW-001: Pwn Request (privileged trigger + actions/checkout of PR head)
        if (hasPrivilegedTrigger && /^actions\/checkout@/i.test(usesStr) && withPair && isMap(withPair.value)) {
          const refPair = getMapPair(withPair.value, 'ref');
          if (refPair && isScalar(refPair.value)) {
            const refVal = String(refPair.value.value);
            if (/pull_request\.head|head_ref/i.test(refVal)) {
              const refSpan = getLineSpan(refPair.value, lc, lines);
              findings.push(
                makeFinding('TW-001', {
                  jobId,
                  stepName,
                  ...refSpan,
                  description: `Privileged workflow (${triggers.join(', ')}) checks out untrusted PR head ref '${refVal}'.`,
                  exploitVector:
                    'Fork PR attacker modifies build scripts/tests in their branch and executes them with base repo secrets & write token.',
                }),
              );
            }
          }
        }

        // TW-003: Unpinned third-party action (must be 40-hex commit SHA)
        const isLocal = usesStr.startsWith('./');
        const isDockerDigest = usesStr.startsWith('docker://') && /@sha256:[0-9a-f]{64}/i.test(usesStr);
        if (!isLocal && !isDockerDigest && usesStr.includes('@')) {
          const refPart = usesStr.split('@')[1]?.trim() ?? '';
          if (!SHA40_RE.test(refPart)) {
            findings.push(
              makeFinding('TW-003', {
                jobId,
                stepName,
                ...span,
                description: `Action '${usesStr}' uses mutable tag/branch '@${refPart}' instead of a 40-char commit SHA.`,
                exploitVector:
                  'Upstream tag hijacking or compromised maintainer account silently pushes malicious code into future CI runs.',
              }),
            );
          }
        }

        // TW-008: actions/checkout without persist-credentials: false when later run steps exist
        if (/^actions\/checkout@/i.test(usesStr) && hasRunStepAfter(stepIdx)) {
          let persistDisabled = false;
          if (withPair && isMap(withPair.value)) {
            const pcPair = getMapPair(withPair.value, 'persist-credentials');
            if (pcPair && isScalar(pcPair.value) && pcPair.value.value === false) {
              persistDisabled = true;
            }
          }
          if (!persistDisabled) {
            findings.push(
              makeFinding('TW-008', {
                jobId,
                stepName,
                ...span,
                description:
                  '`actions/checkout` persists GITHUB_TOKEN in `.git/config` while subsequent `run:` steps execute.',
                exploitVector:
                  'Malicious test or dependency script reads `.git/config` to extract the persisted git authentication header.',
              }),
            );
          }
        }
      }

      // Checks on `run:` shell commands
      if (runPair && isScalar(runPair.value)) {
        const runStr = String(runPair.value.value);
        const span = getLineSpan(runPair.value, lc, lines);

        const expressions = [...runStr.matchAll(EXPR_BLOCK_RE)].map((m) => m[1].trim());
        const seenRulesForStep = new Set<string>();

        for (const expr of expressions) {
          // TW-002: Untrusted GitHub event expression injection
          if (!seenRulesForStep.has('TW-002') && UNTRUSTED_EXPR_PATTERNS.some((p) => p.test(expr))) {
            seenRulesForStep.add('TW-002');
            findings.push(
              makeFinding('TW-002', {
                jobId,
                stepName,
                ...span,
                description: `Untrusted expression \`\${{ ${expr} }}\` is interpolated directly inside a shell \`run:\` block.`,
                exploitVector:
                  'Attacker crafts PR/issue title or branch name containing `$(...)` or `; curl ...` to achieve arbitrary command execution.',
              }),
            );
          }

          // TW-006: Secret serialization / inline secret interpolation
          if (!seenRulesForStep.has('TW-006') && (/toJSON\(\s*secrets\s*\)/i.test(expr) || /\bsecrets\.[A-Z0-9_]+/i.test(expr))) {
            seenRulesForStep.add('TW-006');
            findings.push(
              makeFinding('TW-006', {
                jobId,
                stepName,
                ...span,
                description: `Sensitive secret expression \`\${{ ${expr} }}\` appears directly inside \`run:\` shell script.`,
                exploitVector:
                  'Inline secret interpolation leaks secrets in process args/shell traces; `toJSON(secrets)` exposes all repository secrets.',
              }),
            );
          }

          // TW-009: Workflow inputs interpolated directly in shell
          if (!seenRulesForStep.has('TW-009') && /\binputs\.[a-zA-Z0-9_-]+/i.test(expr)) {
            seenRulesForStep.add('TW-009');
            findings.push(
              makeFinding('TW-009', {
                jobId,
                stepName,
                ...span,
                description: `Workflow input \`\${{ ${expr} }}\` is interpolated directly in \`run:\` instead of passed via \`env:\`.`,
                exploitVector:
                  'Untrusted or malformed caller input breaks out of shell quoting to inject arbitrary commands.',
              }),
            );
          }
        }

        // TW-007: Pipe-to-shell remote code execution
        if (PIPE_TO_SHELL_RE.test(runStr)) {
          findings.push(
            makeFinding('TW-007', {
              jobId,
              stepName,
              ...span,
              description: 'Unverified remote script piped directly into shell (`curl/wget | sh/bash`).',
              exploitVector:
                'Compromised CDN/DNS or MITM serves arbitrary payload executed directly inside the CI runner.',
            }),
          );
        }
      }

      // Also catch `toJSON(secrets)` inside step `env:` values
      const envPair = getMapPair(stepNode, 'env');
      if (envPair && isMap(envPair.value)) {
        for (const ep of envPair.value.items) {
          if (isPair(ep) && isScalar(ep.value)) {
            const valStr = String(ep.value.value);
            if (/toJSON\(\s*secrets\s*\)/i.test(valStr)) {
              const span = getLineSpan(ep.value, lc, lines);
              findings.push(
                makeFinding('TW-006', {
                  jobId,
                  stepName,
                  ...span,
                  description: '`toJSON(secrets)` mapped into step environment exposes every repository secret at once.',
                  exploitVector: 'Any subprocess or log dumper inside the step can harvest all repository secrets.',
                }),
              );
            }
          }
        }
      }
    });
  }

  return { workflowName, triggers, findings, jobsInfo, parseError: null };
}
