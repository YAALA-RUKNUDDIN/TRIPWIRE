import { isMap, isNode, isPair, isScalar, isSeq, parseDocument } from 'yaml';
import { analyzeWorkflow } from './analyzer';
import { UNTRUSTED_EXPR_PATTERNS } from './rules';
import type { DiffLine, PatchResult } from './types';

const EXPR_BLOCK_RE = /\$\{\{([\s\S]*?)\}\}/g;

function computeLineDiff(oldText: string, newText: string): DiffLine[] {
  const a = oldText.split(/\r?\n/);
  const b = newText.split(/\r?\n/);
  const m = a.length;
  const n = b.length;

  // Classic LCS table (clean and fast for workflow files <= 1000 lines)
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (a[i] === b[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }

  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      out.push({ type: 'ctx', text: a[i], oldLine: i + 1, newLine: j + 1 });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      out.push({ type: 'del', text: a[i], oldLine: i + 1 });
      i++;
    } else {
      out.push({ type: 'add', text: b[j], newLine: j + 1 });
      j++;
    }
  }
  while (i < m) {
    out.push({ type: 'del', text: a[i], oldLine: i + 1 });
    i++;
  }
  while (j < n) {
    out.push({ type: 'add', text: b[j], newLine: j + 1 });
    j++;
  }
  return out;
}

function getPair(mapNode: unknown, key: string) {
  if (!isMap(mapNode)) return null;
  for (const item of mapNode.items) {
    if (isPair(item) && isScalar(item.key) && String(item.key.value) === key) {
      return item;
    }
  }
  return null;
}

export function generateAutoFix(yamlText: string): PatchResult {
  const beforeReport = analyzeWorkflow(yamlText);
  const doc = parseDocument(yamlText);
  const appliedFixes: string[] = [];

  if (doc.errors.length > 0 || !isMap(doc.contents)) {
    return {
      originalYaml: yamlText,
      patchedYaml: yamlText,
      appliedFixes: [],
      diffLines: computeLineDiff(yamlText, yamlText),
      beforeReport,
      afterReport: beforeReport,
    };
  }

  const root = doc.contents;

  // 1. TW-004: Ensure restrictive top-level permissions
  const permPair = getPair(root, 'permissions');
  if (!permPair) {
    const insertIdx = root.items.findIndex(
      (it) => isPair(it) && isScalar(it.key) && String(it.key.value) === 'jobs',
    );
    const newPair = doc.createPair('permissions', { contents: 'read' }) as never;
    if (insertIdx >= 0) {
      root.items.splice(insertIdx, 0, newPair);
    } else {
      root.items.push(newPair);
    }
    appliedFixes.push('TW-004: Added top-level `permissions: { contents: read }`');
  } else {
    const val = isNode(permPair.value) ? permPair.value.toJSON() : permPair.value;
    if (val === 'write-all' || (typeof val === 'object' && val !== null && Object.values(val).includes('write'))) {
      permPair.value = doc.createNode({ contents: 'read' }) as never;
      appliedFixes.push('TW-004: Downgraded broad write permissions to `{ contents: read }`');
    }
  }

  // 2. Job & step fixes
  const jobsPair = getPair(root, 'jobs');
  if (jobsPair && isMap(jobsPair.value)) {
    for (const jobItem of jobsPair.value.items) {
      if (!isPair(jobItem) || !isScalar(jobItem.key) || !isMap(jobItem.value)) continue;
      const jobId = String(jobItem.key.value);
      const jobMap = jobItem.value;

      // TW-010: timeout-minutes
      if (!getPair(jobMap, 'timeout-minutes')) {
        const stepsIdx = jobMap.items.findIndex(
          (it) => isPair(it) && isScalar(it.key) && String(it.key.value) === 'steps',
        );
        const toPair = doc.createPair('timeout-minutes', 15) as never;
        if (stepsIdx >= 0) {
          jobMap.items.splice(stepsIdx, 0, toPair);
        } else {
          jobMap.items.push(toPair);
        }
        appliedFixes.push(`TW-010: Added \`timeout-minutes: 15\` to job '${jobId}'`);
      }

      const stepsPair = getPair(jobMap, 'steps');
      if (!stepsPair || !isSeq(stepsPair.value)) continue;
      const stepNodes = stepsPair.value.items;

      stepNodes.forEach((stepNode, idx) => {
        if (!isMap(stepNode)) return;

        // TW-008: actions/checkout persist-credentials: false
        const usesPair = getPair(stepNode, 'uses');
        const hasLaterRun = stepNodes.slice(idx + 1).some((s) => isMap(s) && getPair(s, 'run') !== null);
        if (usesPair && isScalar(usesPair.value) && /^actions\/checkout@/i.test(String(usesPair.value.value)) && hasLaterRun) {
          const withPair = getPair(stepNode, 'with');
          if (!withPair) {
            stepNode.items.push(doc.createPair('with', { 'persist-credentials': false }) as never);
            appliedFixes.push(`TW-008: Set \`persist-credentials: false\` on checkout in '${jobId}'`);
          } else if (isMap(withPair.value) && !getPair(withPair.value, 'persist-credentials')) {
            withPair.value.items.push(doc.createPair('persist-credentials', false) as never);
            appliedFixes.push(`TW-008: Set \`persist-credentials: false\` on checkout in '${jobId}'`);
          }
        }

        // TW-002 / TW-006 / TW-009: Lift inline untrusted expressions, inputs, and secrets in `run:` into `env:`
        const runPair = getPair(stepNode, 'run');
        if (runPair && isScalar(runPair.value)) {
          let runStr = String(runPair.value.value);
          const envVarsToAdd: Record<string, string> = {};
          let untrustedIdx = 1;
          let inputIdx = 1;

          const newRunStr = runStr.replace(EXPR_BLOCK_RE, (fullMatch, innerRaw: string) => {
            const expr = innerRaw.trim();
            if (UNTRUSTED_EXPR_PATTERNS.some((p) => p.test(expr))) {
              const varName = `UNTRUSTED_CTX_${untrustedIdx++}`;
              envVarsToAdd[varName] = fullMatch;
              appliedFixes.push(`TW-002: Lifted untrusted \`${fullMatch}\` to env var \`${varName}\``);
              return `"$${varName}"`;
            }
            if (/\binputs\.[a-zA-Z0-9_-]+/i.test(expr)) {
              const varName = `WORKFLOW_INPUT_${inputIdx++}`;
              envVarsToAdd[varName] = fullMatch;
              appliedFixes.push(`TW-009: Lifted \`${fullMatch}\` to env var \`${varName}\``);
              return `"$${varName}"`;
            }
            const secretMatch = expr.match(/\bsecrets\.([A-Z0-9_]+)/i);
            if (secretMatch) {
              const secName = secretMatch[1].toUpperCase();
              envVarsToAdd[secName] = fullMatch;
              appliedFixes.push(`TW-006: Mapped \`${fullMatch}\` cleanly via step \`env:\``);
              return `"$${secName}"`;
            }
            return fullMatch;
          });

          if (Object.keys(envVarsToAdd).length > 0) {
            runPair.value = doc.createNode(newRunStr) as never;
            const envPair = getPair(stepNode, 'env');
            if (!envPair) {
              const runIdx = stepNode.items.findIndex(
                (it) => isPair(it) && isScalar(it.key) && String(it.key.value) === 'run',
              );
              const newEnvPair = doc.createPair('env', envVarsToAdd) as never;
              if (runIdx >= 0) {
                stepNode.items.splice(runIdx, 0, newEnvPair);
              } else {
                stepNode.items.push(newEnvPair);
              }
            } else if (isMap(envPair.value)) {
              for (const [k, v] of Object.entries(envVarsToAdd)) {
                if (!getPair(envPair.value, k)) {
                  envPair.value.items.push(doc.createPair(k, v) as never);
                }
              }
            }
          }
        }
      });
    }
  }

  const patchedYaml = doc.toString();
  const afterReport = analyzeWorkflow(patchedYaml);
  const diffLines = computeLineDiff(yamlText, patchedYaml);

  return {
    originalYaml: yamlText,
    patchedYaml,
    appliedFixes: [...new Set(appliedFixes)],
    diffLines,
    beforeReport,
    afterReport,
  };
}
